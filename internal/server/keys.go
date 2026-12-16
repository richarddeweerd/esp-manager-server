package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// Public Keys: a group's, which its products without their own use, and a product's own. Setting a
// key where none was in effect takes one form; changing or removing a key in use first shows a
// confirmation page listing the products it applies to, since their devices only accept releases
// signed for the key they were built with.

func (s *Server) keyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/groups/{id}/key", s.checkedForm(s.setGroupKey))
	mux.HandleFunc("POST /admin/products/{product}/key", s.checkedForm(s.setProductKey))
	mux.HandleFunc("POST /admin/groups/{id}/keys", s.checkedForm(s.createGroupKey))
	mux.HandleFunc("POST /admin/groups/{id}/keys/{key}/revoke", s.checkedForm(s.revokeGroupKey))
}

// adminGroup returns the group named in the path, or answers 404 and returns nil.
func (s *Server) adminGroup(w http.ResponseWriter, r *http.Request) *store.Group {
	sess := s.session(r)
	id, ok := groupID(r.PathValue("id"))
	if ok && id != 0 {
		g, err := store.GroupByID(r.Context(), s.db, id)
		if err == nil {
			return g
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.pageError(w, r, sess, err)
			return nil
		}
	}
	s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
	return nil
}

// createGroupKey makes an API key that uploads to every product in the group, those added later
// included.
func (s *Server) createGroupKey(w http.ResponseWriter, r *http.Request) {
	g := s.adminGroup(w, r)
	if g == nil {
		return
	}
	sess := s.session(r)
	var channels []string
	for _, c := range strings.Split(r.PostForm.Get("channels"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			channels = append(channels, c)
		}
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	key, _, err := store.CreateGroupAPIKey(r.Context(), s.db, g, name, channels, sess.User.Actor())
	if err != nil {
		// Only a bad name or channel is refused, in words for people.
		s.showProducts(w, r, http.StatusBadRequest, err.Error(), "", "")
		return
	}
	s.log.Info("group API key created", "group", g.Name, "name", name, "by", sess.User.Actor())
	// Shown once, straight from the POST: never in a URL, a cookie or the log.
	s.render(w, http.StatusOK, "key", view{Title: "New API key", Session: sess,
		Data: keyData{Name: name, Key: key, Channels: channels, Covers: "the products in group " + g.Name, Back: "/admin/products"}})
}

func (s *Server) revokeGroupKey(w http.ResponseWriter, r *http.Request) {
	g := s.adminGroup(w, r)
	if g == nil {
		return
	}
	sess := s.session(r)
	id := r.PathValue("key")
	owner, err := store.APIKeyGroup(r.Context(), s.db, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && owner != g.ID) {
		s.renderError(w, sess, http.StatusNotFound, "The group "+g.Name+" has no such API key.")
		return
	}
	if err == nil {
		err = store.RevokeAPIKey(r.Context(), s.db, id, sess.User.Actor())
	}
	if errors.Is(err, store.ErrNotFound) {
		redirect(w, r, "/admin/products", "That key was revoked already.")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("group API key revoked", "group", g.Name, "key", id, "by", sess.User.Actor())
	redirect(w, r, "/admin/products", "Revoked the key "+id+". Uploads with it are refused from now on.")
}

// keyChangeData is the confirmation page for changing or removing a Public Key in use.
type keyChangeData struct {
	// Action is the form's address; Subject names what the key belongs to, for the heading.
	Action, Subject string
	// Old and New are the fingerprints of the key in effect before and after; New is "" when
	// none is left.
	Old, New string
	// PEM is the new key, sent again with the confirmation; Clear asks to remove the key.
	PEM   string
	Clear bool
	// Products are the products whose key in effect changes.
	Products []string
	// Back is where Cancel goes.
	Back string
}

// keyForm reads a key form: the pasted key, or clear=1 to remove the key. The key is checked.
func keyForm(r *http.Request) (pem string, clear bool, err error) {
	clear = r.PostForm.Get("clear") == "1"
	if clear {
		return "", true, nil
	}
	pem, err = store.CleanPublicKey(r.PostForm.Get("public_key"))
	if err == nil && pem == "" {
		err = &keyProblem{"Paste the Public Key."}
	}
	return pem, false, err
}

type keyProblem struct{ msg string }

func (e *keyProblem) Error() string { return e.msg }

func (s *Server) setGroupKey(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	id, ok := groupID(r.PathValue("id"))
	if !ok || id == 0 {
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
		return
	}
	g, err := store.GroupByID(r.Context(), s.db, id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	pem, clear, err := keyForm(r)
	if err != nil {
		s.showProducts(w, r, http.StatusBadRequest, err.Error(), "", "")
		return
	}
	if pem == g.PublicKeyPEM {
		redirect(w, r, "/admin/products", "The group's Public Key is unchanged.")
		return
	}
	users, err := store.GroupKeyUsers(r.Context(), s.db, g.ID)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	if g.PublicKeyPEM != "" && len(users) > 0 && r.PostForm.Get("confirm") != "1" {
		s.render(w, http.StatusOK, "keychange", view{Title: "Change the Public Key of " + g.Name, Session: sess,
			Data: keyChangeData{Action: r.URL.Path, Subject: "the group " + g.Name, Old: store.KeyFingerprint(g.PublicKeyPEM),
				New: store.KeyFingerprint(pem), PEM: pem, Clear: clear, Products: users, Back: "/admin/products"}})
		return
	}
	if err := store.SetGroupKey(r.Context(), s.db, g.ID, pem, sess.User.Actor()); err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("group key changed", "group", g.Name, "key", store.KeyFingerprint(pem), "by", sess.User.Actor())
	msg := "Set the group's Public Key. Its products without their own use it now."
	if clear {
		msg = "Removed the group's Public Key. Its products without their own refuse uploads until they get one."
	}
	redirect(w, r, "/admin/products", msg)
}

func (s *Server) setProductKey(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	pem, clear, err := keyForm(r)
	if err != nil {
		s.showProduct(w, r, p, http.StatusBadRequest, err.Error(), "", "settings")
		return
	}
	back := "/admin/products/" + p.Name + "?tab=settings"
	if pem == p.PublicKeyPEM {
		redirect(w, r, back, "The Public Key is unchanged.")
		return
	}
	before, err := p.KeyInEffect(r.Context(), s.db)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	next := *p
	next.PublicKeyPEM = pem
	after, err := next.KeyInEffect(r.Context(), s.db)
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	if before.PEM != "" && after.PEM != before.PEM && r.PostForm.Get("confirm") != "1" {
		s.render(w, http.StatusOK, "keychange", view{Title: "Change the Public Key of " + p.Name, Session: sess,
			Data: keyChangeData{Action: r.URL.Path, Subject: p.Name, Old: store.KeyFingerprint(before.PEM),
				New: store.KeyFingerprint(after.PEM), PEM: pem, Clear: clear, Products: []string{p.Name}, Back: back}})
		return
	}
	if err := store.SetProductKey(r.Context(), s.db, p, pem, sess.User.Actor()); err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	s.log.Info("product key changed", "product", p.Name, "key", store.KeyFingerprint(pem), "by", sess.User.Actor())
	msg := "Set " + p.Name + "'s Public Key."
	switch {
	case clear && after.PEM != "":
		msg = p.Name + " uses the group's Public Key now."
	case clear:
		msg = "Removed " + p.Name + "'s Public Key. It refuses uploads until it has one."
	}
	redirect(w, r, back, msg)
}
