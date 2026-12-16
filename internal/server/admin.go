package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/manifest"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// The admin interface: products, their channels and history, uploads, Make current, deleting
// releases, device tokens and API keys. Every page needs a session; every form its CSRF token.

func (s *Server) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/products", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/products", s.loggedIn(s.productsPage))
	mux.HandleFunc("POST /admin/products", s.checkedForm(s.createProduct))
	mux.HandleFunc("GET /admin/products/{product}", s.loggedIn(s.productPage))
	mux.HandleFunc("POST /admin/products/{product}/token", s.checkedForm(s.setToken))
	mux.HandleFunc("POST /admin/products/{product}/install-page", s.checkedForm(s.setInstallPage))
	mux.HandleFunc("POST /admin/products/{product}/releases", s.loggedIn(s.adminUpload))
	mux.HandleFunc("GET /admin/products/{product}/releases/{id}", s.loggedIn(s.releasePage))
	mux.HandleFunc("POST /admin/products/{product}/releases/{id}/current", s.checkedForm(s.makeCurrent))
	mux.HandleFunc("POST /admin/products/{product}/releases/{id}/delete", s.checkedForm(s.deleteRelease))
	mux.HandleFunc("POST /admin/products/{product}/keys", s.checkedForm(s.createKey))
	mux.HandleFunc("POST /admin/products/{product}/keys/{id}/revoke", s.checkedForm(s.revokeKey))
	mux.HandleFunc("GET /admin/audit", s.loggedIn(s.auditPage))
	s.groupRoutes(mux)
	s.installRoutes(mux)
}

type productsData struct {
	Sections        []groupSection
	Groups          []store.Group
	Count           int
	PublicURL       string
	Name, PublicKey string
	Group           int64
}

func (s *Server) productsPage(w http.ResponseWriter, r *http.Request) {
	s.showProducts(w, r, http.StatusOK, "", "", "")
}

func (s *Server) showProducts(w http.ResponseWriter, r *http.Request, status int, problem, name, key string) {
	sess := s.session(r)
	list, err := store.ListProducts(r.Context(), s.db, time.Now())
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	groups, err := store.Groups(r.Context(), s.db)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	group, _ := groupID(r.PostForm.Get("group"))
	secs := sections(groups, list)
	for i := range secs {
		if secs[i].Group == nil {
			continue
		}
		if secs[i].Keys, err = store.ListAPIKeys(r.Context(), s.db, store.GroupKeys(secs[i].Group)); err != nil {
			s.pageError(w, r, sess, err)
			return
		}
	}
	s.render(w, status, "products", view{Title: "Products", Session: sess, Error: problem, Message: flash(w, r),
		Data: productsData{Sections: secs, Groups: groups, Count: len(list),
			PublicURL: s.cfg.PublicURL.String(), Name: name, PublicKey: key, Group: group}})
}

func (s *Server) createProduct(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	name, key := strings.TrimSpace(r.PostForm.Get("name")), r.PostForm.Get("public_key")
	if err := store.CheckProductName(name); err != nil {
		s.showProducts(w, r, http.StatusBadRequest, err.Error(), name, key)
		return
	}
	if _, err := store.CleanPublicKey(key); err != nil {
		s.showProducts(w, r, http.StatusBadRequest, err.Error(), name, key)
		return
	}
	if _, err := store.ProductByName(r.Context(), s.db, name); err == nil {
		s.showProducts(w, r, http.StatusConflict, "There's a product called "+name+" already.", name, key)
		return
	}
	group, ok := groupID(r.PostForm.Get("group"))
	if !ok {
		s.showProducts(w, r, http.StatusBadRequest, "Pick a group from the list.", name, key)
		return
	}
	p, err := store.CreateProduct(r.Context(), s.db, name, key)
	if err == nil {
		err = store.Audit(r.Context(), s.db, sess.User.Actor(), "create-product", p.Name, map[string]any{})
	}
	if err == nil && group != 0 {
		// A group deleted meanwhile leaves the product in none.
		if _, err = store.SetProductGroup(r.Context(), s.db, p, group, sess.User.Actor()); errors.Is(err, store.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("product created", "product", p.Name, "by", sess.User.Actor())
	redirect(w, r, "/admin/products/"+p.Name+"?tab=upload", "Created "+p.Name+". Upload its first release.")
}

// adminProduct returns the product the path names, or answers 404 with a page.
func (s *Server) adminProduct(w http.ResponseWriter, r *http.Request) *store.Product {
	p, err := store.ProductByName(r.Context(), s.db, r.PathValue("product"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, s.session(r), http.StatusNotFound, "There's no product called "+r.PathValue("product")+".")
		return nil
	}
	if err != nil {
		s.pageError(w, r, s.session(r), err)
		return nil
	}
	return p
}

// productTabs are the product page's tabs; the first is the default.
var productTabs = []string{"channels", "upload", "access", "settings"}

type productData struct {
	// Tab is the tab shown: one of productTabs.
	Tab     string
	Product *store.Product
	// GroupName is the product's group, "" for none; ActiveKeys counts keys not revoked.
	GroupName  string
	ActiveKeys int
	Groups     []store.Group
	Channels   []*store.Channel
	Keys       []store.APIKeyInfo
	// GroupKeys are the group's active API keys, which upload here too.
	GroupKeys    []store.APIKeyInfo
	PublicURL    string
	Channel      string
	MaxImageSize int64
	// Manifest fetches by channel, image downloads by SHA-256, and boards installed from the
	// public page by release id.
	Fetches, Downloads, Installs map[string]store.Counts
	// InstallURL is the public install page's link, "" while it's off; InstallOffer is the release
	// it offers, nil when its channel serves nothing.
	InstallURL   string
	InstallOffer *store.Release
	// InstallsOffered counts boards installed from the public page with the offered release,
	// InstallsAll with any.
	InstallsOffered, InstallsAll store.Counts
	// Key is the Public Key the product's uploads are checked against; KeyFingerprint names it.
	Key            store.KeyInEffect
	KeyFingerprint string
}

func (s *Server) productPage(w http.ResponseWriter, r *http.Request) {
	if p := s.adminProduct(w, r); p != nil {
		tab := r.URL.Query().Get("tab")
		if !slices.Contains(productTabs, tab) {
			tab = productTabs[0]
		}
		s.showProduct(w, r, p, http.StatusOK, "", "", tab)
	}
}

// showProduct shows the product page on tab, with a problem from a form on it when not empty.
func (s *Server) showProduct(w http.ResponseWriter, r *http.Request, p *store.Product, status int, problem, channel, tab string) {
	sess := s.session(r)
	channels, err := store.Channels(r.Context(), s.db, p.ID)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	keys, err := store.ListAPIKeys(r.Context(), s.db, store.ProductKeys(p))
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	groups, err := store.Groups(r.Context(), s.db)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	now := time.Now()
	fetches, err := store.ProductCounts(r.Context(), s.db, p.ID, store.CountManifest, now)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	downloads, err := store.ProductCounts(r.Context(), s.db, p.ID, store.CountImage, now)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	installs, err := store.ProductCounts(r.Context(), s.db, p.ID, store.CountInstall, now)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	offer, err := store.OfferedRelease(r.Context(), s.db, p)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, sess, err)
		return
	}
	d := productData{Tab: tab, Product: p, Groups: groups, Channels: channels, Keys: keys, PublicURL: s.cfg.PublicURL.String(),
		Channel: channel, MaxImageSize: s.cfg.MaxImageSize, Fetches: fetches, Downloads: downloads, Installs: installs,
		InstallOffer: offer}
	if p.Install.On() {
		d.InstallURL = d.PublicURL + "/install/" + p.Install.Slug
	}
	if d.Key, err = p.KeyInEffect(r.Context(), s.db); err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	d.KeyFingerprint = store.KeyFingerprint(d.Key.PEM)
	for id, c := range installs {
		if offer != nil && id == strconv.FormatInt(offer.ID, 10) {
			d.InstallsOffered = c
		}
		d.InstallsAll.Today += c.Today
		d.InstallsAll.Week += c.Week
		d.InstallsAll.Month += c.Month
		d.InstallsAll.All += c.All
	}
	for _, g := range groups {
		if g.ID == p.GroupID {
			d.GroupName = g.Name
		}
	}
	for _, k := range keys {
		if k.RevokedAt == nil {
			d.ActiveKeys++
		}
	}
	if p.GroupID != 0 {
		groupKeys, err := store.ListAPIKeys(r.Context(), s.db, store.KeyOwner{GroupID: p.GroupID})
		if err != nil {
			s.pageError(w, r, sess, err)
			return
		}
		for _, k := range groupKeys {
			if k.RevokedAt == nil {
				d.GroupKeys = append(d.GroupKeys, k)
			}
		}
	}
	s.render(w, status, "product", view{Title: p.Name, Session: sess, Error: problem, Message: flash(w, r), Data: d})
}

func (s *Server) setToken(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	token, message := "", "Any device can fetch "+p.Name+"'s firmware now."
	if r.PostForm.Get("clear") != "1" {
		token = strings.TrimSpace(r.PostForm.Get("token"))
		if token == "" {
			s.showProduct(w, r, p, http.StatusBadRequest, "Type the device token, or tick the box to stop requiring one.", "", "access")
			return
		}
		message = "Devices must send the new token from now on."
	} else if r.PostForm.Get("confirm") != "1" {
		s.showProduct(w, r, p, http.StatusBadRequest, "Tick the box to stop requiring a token.", "", "access")
		return
	}
	err := store.SetDeviceToken(r.Context(), s.db, p, token, sess.User.Actor())
	var bad *store.BadInput
	if errors.As(err, &bad) {
		s.showProduct(w, r, p, http.StatusBadRequest, bad.Error(), "", "access")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	redirect(w, r, "/admin/products/"+p.Name+"?tab=access", message)
}

// setInstallPage switches the public install page on or off, gives it a new link, or changes what
// it offers: "channel:<name>" follows that channel's current release, "release:<id>" pins one.
func (s *Server) setInstallPage(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	page := p.Install
	var action, message string
	switch r.PostForm.Get("action") {
	case "on":
		action, message = "public-install-on", "The public install page is on: anyone with its link can install "+p.Name+"."
		if !page.On() {
			page.Slug = store.NewInstallSlug()
		}
	case "off":
		action, message = "public-install-off", "The public install page is off; its link no longer works."
		page.Slug = ""
	case "new-link":
		if !page.On() {
			s.showProduct(w, r, p, http.StatusBadRequest, "Switch the public install page on first.", "", "access")
			return
		}
		action, message = "public-install-new-link", "The public install page has a new link; the old one no longer works."
		page.Slug = store.NewInstallSlug()
	case "offer":
		action, message = "public-install-offer", "The public install page offers what you chose."
		kind, value, _ := strings.Cut(r.PostForm.Get("offer"), ":")
		switch kind {
		case "channel":
			if !store.ValidChannel(value) {
				s.showProduct(w, r, p, http.StatusBadRequest, "That isn't a channel name.", "", "access")
				return
			}
			page.Channel, page.ReleaseID = value, 0
		case "release":
			id, err := strconv.ParseInt(value, 10, 64)
			if err != nil || id <= 0 {
				s.showProduct(w, r, p, http.StatusBadRequest, "Choose a release to offer.", "", "access")
				return
			}
			page.ReleaseID = id
		default:
			s.showProduct(w, r, p, http.StatusBadRequest, "Choose what the page offers.", "", "access")
			return
		}
	default:
		s.showProduct(w, r, p, http.StatusBadRequest, "The form asked for nothing the server knows.", "", "access")
		return
	}
	err := store.SetInstallPage(r.Context(), s.db, p, page, sess.User.Actor(), action)
	if errors.Is(err, store.ErrNotFound) {
		s.showProduct(w, r, p, http.StatusBadRequest, "That release isn't one of "+p.Name+"'s.", "", "access")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	redirect(w, r, "/admin/products/"+p.Name+"?tab=access", message)
}

// adminUpload is the upload form: the API's checks, with the session's CSRF token instead of
// an API key. The form is multipart, so checkedForm can't read it.
func (s *Server) adminUpload(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	if !s.sameOrigin(r) {
		s.renderError(w, sess, http.StatusForbidden, "The form didn't come from this site's own page.")
		return
	}
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	s.limitUploadTime(w)
	f, err := s.readForm(r, sess.CSRF)
	if f != nil {
		defer f.close()
	}
	if errors.Is(err, errForgedForm) || (err == nil && !tokensMatch(f.csrf, sess.CSRF)) {
		s.renderError(w, sess, http.StatusForbidden,
			"The form was refused: it didn't come from this site's own page. Reload the page and try again.")
		return
	}
	var res *uploaded
	if err == nil {
		res, err = s.publishUpload(r, p, f, sess.User.Actor())
	}
	channel := ""
	if f != nil {
		channel = f.channel
	}
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		s.log.Info("upload refused", "product", p.Name, "error", ae.Code, "message", ae.Message, "by", sess.User.Actor())
		s.showProduct(w, r, p, ae.status, "The upload was refused ("+ae.Code+"): "+ae.Message, channel, "upload")
	case err != nil:
		s.pageError(w, r, sess, err)
	case res.Unchanged && res.Factory != nil:
		s.log.Info("factory image added", "product", p.Name, "channel", res.Channel, "version", res.Version,
			"chip", res.Factory.Chip, "by", sess.User.Actor())
		redirect(w, r, "/admin/products/"+p.Name, fmt.Sprintf("Added the factory image to %s on %s.", res.Version, res.Channel))
	case res.Unchanged:
		redirect(w, r, "/admin/products/"+p.Name, res.Channel+" serves this Manifest already; nothing changed.")
	default:
		s.log.Info("release published", "product", p.Name, "channel", res.Channel, "version", res.Version,
			"previous", res.Previous, "downgrade", res.Downgrade, "by", sess.User.Actor())
		redirect(w, r, "/admin/products/"+p.Name, fmt.Sprintf("%s serves %s now.", res.Channel, res.Version))
	}
}

// release returns the release the path names, of product p, or answers 404.
func (s *Server) release(w http.ResponseWriter, r *http.Request, p *store.Product) *store.Release {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var rel *store.Release
	if err == nil {
		rel, err = store.ReleaseByID(r.Context(), s.db, p.ID, id)
	}
	if err != nil && (errors.Is(err, store.ErrNotFound) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange)) {
		s.renderError(w, s.session(r), http.StatusNotFound, p.Name+" has no such release.")
		return nil
	}
	if err != nil {
		s.pageError(w, r, s.session(r), err)
		return nil
	}
	return rel
}

type releaseData struct {
	Product        *store.Product
	Release        *store.Release
	CurrentVersion string
	// Older is set when the release is older than the channel's current one.
	Older bool
	// LastUse is set when no other release uses the release's image.
	LastUse bool
	// Factory is the factory image stored with the release's image, or nil.
	Factory *store.FactoryImage
}

func (s *Server) releasePage(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	rel := s.release(w, r, p)
	if rel == nil {
		return
	}
	sess := s.session(r)
	d := releaseData{Product: p, Release: rel}
	cur, err := store.Current(r.Context(), s.db, p.ID, rel.Channel)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	d.CurrentVersion = cur.Version
	a, errA := manifest.ParseSemVer(rel.Version)
	b, errB := manifest.ParseSemVer(cur.Version)
	d.Older = errA == nil && errB == nil && manifest.Compare(a, b) < 0
	var users int
	if err := s.db.QueryRowContext(r.Context(), `SELECT count(*) FROM releases WHERE product_id = ? AND sha256 = ?`,
		p.ID, rel.SHA256).Scan(&users); err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	d.LastUse = users == 1
	if rel.FactoryChip != "" {
		if d.Factory, err = store.FactoryImageFor(r.Context(), s.db, p.ID, rel.SHA256); err != nil {
			s.pageError(w, r, sess, err)
			return
		}
	}
	s.render(w, http.StatusOK, "release", view{Title: rel.Version, Session: sess, Message: flash(w, r), Data: d})
}

func (s *Server) makeCurrent(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	rel := s.release(w, r, p)
	if rel == nil {
		return
	}
	sess := s.session(r)
	previous, err := store.MakeCurrent(r.Context(), s.db, p, rel.ID, sess.User.Actor())
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("release made current", "product", p.Name, "channel", rel.Channel, "version", rel.Version,
		"previous", previous, "by", sess.User.Actor())
	redirect(w, r, "/admin/products/"+p.Name,
		fmt.Sprintf("%s serves %s again, instead of %s.", rel.Channel, rel.Version, previous))
}

func (s *Server) deleteRelease(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	rel := s.release(w, r, p)
	if rel == nil {
		return
	}
	sess := s.session(r)
	if r.PostForm.Get("confirm") != "1" {
		s.renderError(w, sess, http.StatusBadRequest, "Tick the box to delete the release.")
		return
	}
	// Held until the image is gone, so an upload of the same image waits and puts it back.
	s.images.Lock()
	err := store.DeleteRelease(r.Context(), s.db, p, rel.ID, sess.User.Actor(), func(sha string) error {
		if s.beforeImageRemoval != nil {
			s.beforeImageRemoval()
		}
		// The database no longer knows the image, so a file left behind only takes space.
		if err := os.Remove(s.imagePath(p.Name, sha)); err != nil {
			s.log.Error("removing an unused image", "product", p.Name, "sha256", sha, "error", err.Error())
		}
		return nil
	})
	s.images.Unlock()
	if errors.Is(err, store.ErrCurrent) {
		s.renderError(w, sess, http.StatusConflict,
			rel.Version+" is what "+rel.Channel+" serves, so it can't be deleted. Make another release current first.")
		return
	}
	if errors.Is(err, store.ErrOffered) {
		s.renderError(w, sess, http.StatusConflict,
			rel.Version+" is what the public install page offers, so it can't be deleted. Change the page's offer on the Access tab first.")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("release deleted", "product", p.Name, "channel", rel.Channel, "version", rel.Version, "by", sess.User.Actor())
	redirect(w, r, "/admin/products/"+p.Name, fmt.Sprintf("Deleted %s from %s.", rel.Version, rel.Channel))
}

// keyData is the page showing a new API key once. Covers says what it uploads to; Back is where
// Done goes.
type keyData struct {
	Name, Key, Covers, Back string
	Channels                []string
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	if p := s.adminProduct(w, r); p != nil {
		s.createAPIKey(w, r, store.ProductKeys(p), "/admin/products/"+p.Name+"?tab=access", func(problem string) {
			s.showProduct(w, r, p, http.StatusBadRequest, problem, "", "access")
		})
	}
}

func (s *Server) revokeKey(w http.ResponseWriter, r *http.Request) {
	if p := s.adminProduct(w, r); p != nil {
		s.revokeAPIKey(w, r, store.ProductKeys(p), r.PathValue("id"), "/admin/products/"+p.Name+"?tab=access")
	}
}

// createAPIKey makes an API key for owner from the form and shows it once; refuse shows the form's
// page again with a problem. back is where the key page's Done goes.
func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request, owner store.KeyOwner, back string, refuse func(problem string)) {
	sess := s.session(r)
	key, info, err := store.CreateAPIKey(r.Context(), s.db, owner, r.PostForm.Get("name"), r.PostForm.Get("channels"), sess.User.Actor())
	var bad *store.BadInput
	if errors.As(err, &bad) {
		refuse(bad.Error())
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("API key created", "for", owner.Describe(), "key", info.ID, "name", info.Name, "by", sess.User.Actor())
	// Shown once, straight from the POST: never in a URL, a cookie or the log.
	s.render(w, http.StatusOK, "key", view{Title: "New API key", Session: sess,
		Data: keyData{Name: info.Name, Key: key, Channels: info.Channels, Covers: owner.Describe(), Back: back}})
}

// revokeAPIKey revokes owner's key id and goes back.
func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request, owner store.KeyOwner, id, back string) {
	sess := s.session(r)
	err := store.RevokeAPIKey(r.Context(), s.db, &owner, id, sess.User.Actor())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, sess, http.StatusNotFound, "There's no such API key for "+owner.Describe()+".")
	case errors.Is(err, store.ErrRevoked):
		redirect(w, r, back, "That key was revoked already.")
	case err != nil:
		s.pageError(w, r, sess, err)
	default:
		s.log.Info("API key revoked", "for", owner.Describe(), "key", id, "by", sess.User.Actor())
		redirect(w, r, back, "Revoked the key "+id+". Uploads with it are refused from now on.")
	}
}

// auditPageSize is how many audit entries one page shows.
const auditPageSize = 100

type auditData struct {
	Product string
	Entries []store.AuditEntry
	// Older links to the next page, when there is one.
	Older string
}

// auditPage shows the audit log, newest first, for all products or the one ?product= names, a
// page at a time: ?before= is the ID the page starts below.
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	q := r.URL.Query()
	product := q.Get("product")
	if product != "" && store.CheckProductName(product) != nil {
		s.renderError(w, sess, http.StatusNotFound, "There's no product called "+product+".")
		return
	}
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			s.renderError(w, sess, http.StatusBadRequest, "That page of the audit log doesn't exist.")
			return
		}
		before = n
	}
	entries, more, err := store.AuditLog(r.Context(), s.db, product, before, auditPageSize)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	d := auditData{Product: product, Entries: entries}
	if more {
		v := url.Values{"before": {strconv.FormatInt(entries[len(entries)-1].ID, 10)}}
		if product != "" {
			v.Set("product", product)
		}
		d.Older = "/admin/audit?" + v.Encode()
	}
	title := "Audit log"
	if product != "" {
		title += " · " + product
	}
	s.render(w, http.StatusOK, "audit", view{Title: title, Session: sess, Data: d})
}
