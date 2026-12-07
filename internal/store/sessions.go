package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// SessionIdle is how long a session lasts without a request.
const SessionIdle = 12 * time.Hour

// SessionMaxAge is how long a session lasts at most, used or not. Group membership is only checked
// at login, so this is how long someone removed from the admin group can keep working.
const SessionMaxAge = 24 * time.Hour

// How often a session's last_seen_at is written: not on every request.
const touchEvery = time.Minute

// User kinds: someone who logged in through OIDC, or the break-glass account.
const (
	UserOIDC  = "oidc"
	UserLocal = "local"
)

// User is someone who logged in to the admin interface.
type User struct {
	ID      int64
	Kind    string
	Issuer  string
	Subject string
	Name    string
	Email   string
}

// Actor is how the audit log names the user.
func (u *User) Actor() string {
	if u.Kind == UserLocal {
		return u.Subject + " (break-glass account)"
	}
	switch {
	case u.Name != "" && u.Email != "":
		return u.Name + " <" + u.Email + ">"
	case u.Email != "":
		return u.Email
	case u.Name != "":
		return u.Name
	}
	return "user " + u.Subject
}

// Display is the name the pages show.
func (u *User) Display() string {
	if u.Kind == UserLocal {
		return u.Subject
	}
	if u.Name != "" {
		return u.Name
	}
	if u.Email != "" {
		return u.Email
	}
	return u.Subject
}

// LoginUser records a login: it adds the user the first time, and keeps the name and email the
// provider sent last.
func LoginUser(ctx context.Context, db *sql.DB, kind, issuer, subject, name, email string) (*User, error) {
	now := time.Now().Unix()
	u := &User{Kind: kind, Issuer: issuer, Subject: subject, Name: name, Email: email}
	err := db.QueryRowContext(ctx, `
		INSERT INTO users (kind, issuer, subject, name, email, created_at, last_login_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (kind, issuer, subject) DO UPDATE
		SET name = excluded.name, email = excluded.email, last_login_at = excluded.last_login_at
		RETURNING id`, kind, issuer, subject, name, email, now, now).Scan(&u.ID)
	if err != nil {
		return nil, err
	}
	return u, nil
}

// Session is a logged-in browser.
type Session struct {
	User *User
	// CSRF is the token every form of the session carries.
	CSRF string
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand doesn't fail on supported platforms
	}
	return hex.EncodeToString(b)
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// CreateSession starts a session for user and returns its ID for the cookie: 256 random bits,
// of which only the SHA-256 is stored. Expired sessions are removed on the way.
func CreateSession(ctx context.Context, db *sql.DB, user *User) (string, *Session, error) {
	now := time.Now()
	if _, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?`,
		now.Add(-SessionIdle).Unix(), now.Add(-SessionMaxAge).Unix()); err != nil {
		return "", nil, err
	}
	id, csrf := randomHex(32), randomHex(32)
	if _, err := db.ExecContext(ctx, `INSERT INTO sessions (id_sha256, user_id, csrf_token, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?)`, hashHex(id), user.ID, csrf, now.Unix(), now.Unix()); err != nil {
		return "", nil, err
	}
	return id, &Session{User: user, CSRF: csrf}, nil
}

// SessionByID returns the session with the cookie's id, or ErrNotFound when there's none, it was
// idle for SessionIdle or it started more than SessionMaxAge ago.
func SessionByID(ctx context.Context, db *sql.DB, id string) (*Session, error) {
	if len(id) != 64 {
		return nil, ErrNotFound
	}
	h := hashHex(id)
	s := &Session{User: &User{}}
	var created, lastSeen int64
	err := db.QueryRowContext(ctx, `
		SELECT s.csrf_token, s.created_at, s.last_seen_at, u.id, u.kind, u.issuer, u.subject, u.name, u.email
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_sha256 = ?`, h).Scan(
		&s.CSRF, &created, &lastSeen, &s.User.ID, &s.User.Kind, &s.User.Issuer, &s.User.Subject, &s.User.Name, &s.User.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	seen := time.Unix(lastSeen, 0)
	if now.Sub(seen) > SessionIdle || now.Sub(time.Unix(created, 0)) > SessionMaxAge {
		db.ExecContext(ctx, `DELETE FROM sessions WHERE id_sha256 = ?`, h)
		return nil, ErrNotFound
	}
	if now.Sub(seen) >= touchEvery {
		if _, err := db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id_sha256 = ?`, now.Unix(), h); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// DeleteSession ends the session with the cookie's id.
func DeleteSession(ctx context.Context, db *sql.DB, id string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE id_sha256 = ?`, hashHex(id))
	return err
}
