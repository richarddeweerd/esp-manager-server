package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// Product groups organise the product list, a heading with its products under it, and can hold a
// Public Key for their products that have none of their own.

func (s *Server) groupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/groups", s.checkedForm(s.createGroup))
	mux.HandleFunc("POST /admin/groups/{id}", s.checkedForm(s.updateGroup))
	mux.HandleFunc("POST /admin/groups/{id}/delete", s.checkedForm(s.deleteGroup))
	mux.HandleFunc("POST /admin/groups/{id}/key", s.checkedForm(s.setGroupKey))
	mux.HandleFunc("POST /admin/products/{product}/group", s.checkedForm(s.setGroup))
}

// groupSection is a group's heading in the product list, with its products; Group is nil for the
// products in none.
type groupSection struct {
	Group    *store.Group
	Products []store.ProductSummary
	// Fetches is the Manifest fetches of the group's products in the last 30 days.
	Fetches int64
}

// sections puts products under their groups, by name, with the ungrouped ones last. Empty groups
// are listed too, so they can be renamed or deleted.
func sections(groups []store.Group, products []store.ProductSummary) []groupSection {
	byID := map[int64]int{}
	out := make([]groupSection, 0, len(groups)+1)
	for i := range groups {
		byID[groups[i].ID] = len(out)
		out = append(out, groupSection{Group: &groups[i]})
	}
	var none groupSection
	for _, p := range products {
		sec := &none
		if i, ok := byID[p.GroupID]; ok {
			sec = &out[i]
		}
		sec.Products = append(sec.Products, p)
		sec.Fetches += p.Fetches
	}
	if len(none.Products) > 0 {
		out = append(out, none)
	}
	return out
}

func groupID(s string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	id, err := strconv.ParseInt(s, 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	g, err := store.CreateGroup(r.Context(), s.db, r.PostForm.Get("name"), r.PostForm.Get("description"), sess.User.Actor())
	if err != nil {
		s.groupProblem(w, r, sess, err)
		return
	}
	s.log.Info("group created", "group", g.Name, "by", sess.User.Actor())
	redirect(w, r, "/admin/products", "Created the group "+g.Name+". Put products in it from their pages.")
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	id, ok := groupID(r.PathValue("id"))
	if !ok || id == 0 {
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
		return
	}
	name := r.PostForm.Get("name")
	if err := store.UpdateGroup(r.Context(), s.db, id, name, r.PostForm.Get("description"), sess.User.Actor()); err != nil {
		s.groupProblem(w, r, sess, err)
		return
	}
	redirect(w, r, "/admin/products", "Saved the group.")
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	id, ok := groupID(r.PathValue("id"))
	if !ok || id == 0 {
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
		return
	}
	if err := store.DeleteGroup(r.Context(), s.db, id, sess.User.Actor()); err != nil {
		s.groupProblem(w, r, sess, err)
		return
	}
	redirect(w, r, "/admin/products", "Deleted the group.")
}

func (s *Server) setGroupKey(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	id, ok := groupID(r.PathValue("id"))
	if !ok || id == 0 {
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
		return
	}
	if err := store.SetGroupKey(r.Context(), s.db, id, r.PostForm.Get("public_key"), sess.User.Actor()); err != nil {
		s.groupProblem(w, r, sess, err)
		return
	}
	redirect(w, r, "/admin/products", "Set the group's Public Key. Its products without their own use it now.")
}

// groupProblem shows why a group change was refused on the product list, or a server error.
func (s *Server) groupProblem(w http.ResponseWriter, r *http.Request, sess *store.Session, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, sess, http.StatusNotFound, "There's no such group.")
	case errors.Is(err, store.ErrGroupExists):
		s.showProducts(w, r, http.StatusConflict, "There's a group with that name already.", "", "")
	case errors.Is(err, store.ErrGroupHasKey):
		s.showProducts(w, r, http.StatusConflict, "The group has a Public Key already.", "", "")
	case errors.Is(err, store.ErrGroupNotEmpty):
		s.showProducts(w, r, http.StatusConflict, "Only an empty group can be deleted: move its products to another group, or to none, first.", "", "")
	default:
		var bad *store.BadInput
		if errors.As(err, &bad) {
			s.showProducts(w, r, http.StatusBadRequest, bad.Error(), "", "")
			return
		}
		s.pageError(w, r, sess, err)
	}
}

func (s *Server) setGroup(w http.ResponseWriter, r *http.Request) {
	p := s.adminProduct(w, r)
	if p == nil {
		return
	}
	sess := s.session(r)
	id, ok := groupID(r.PostForm.Get("group"))
	if !ok {
		s.showProduct(w, r, p, http.StatusBadRequest, "Pick a group from the list.", "", "settings")
		return
	}
	before := p.PublicKeyPEM
	err := store.SetProductGroup(r.Context(), s.db, p, id, sess.User.Actor())
	if errors.Is(err, store.ErrNotFound) {
		s.showProduct(w, r, p, http.StatusBadRequest, "That group no longer exists.", "", "settings")
		return
	}
	if err != nil {
		s.pageError(w, r, sess, err)
		return
	}
	kept := ""
	if before == "" && p.PublicKeyPEM != "" {
		kept = " It keeps its old group's Public Key as its own, so its devices still accept its releases."
	}
	if id == 0 {
		redirect(w, r, "/admin/products/"+p.Name+"?tab=settings", p.Name+" is in no group now."+kept)
		return
	}
	redirect(w, r, "/admin/products/"+p.Name+"?tab=settings", "Moved "+p.Name+" to its group."+kept)
}
