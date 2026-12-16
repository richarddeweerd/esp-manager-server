package server

import (
	"context"
	"errors"
	"time"

	"github.com/richarddeweerd/esp-manager-server/internal/images"
	"github.com/richarddeweerd/esp-manager-server/internal/store"
)

// sweep removes image files nothing refers to. It runs at start-up and every purgeEvery.
func (s *Server) sweep(ctx context.Context, now time.Time) {
	s.images.Sweep(ctx, now, func(ctx context.Context, product, sha string) (images.Use, error) {
		if _, err := store.ProductByName(ctx, s.db, product); errors.Is(err, store.ErrNotFound) {
			return images.UnknownProduct, nil
		} else if err != nil {
			return images.Used, err
		}
		known, err := store.ImageKnown(ctx, s.db, product, sha)
		if known || err != nil {
			return images.Used, err
		}
		return images.Unused, nil
	}, s.log)
}
