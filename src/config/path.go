package config

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

var (
	ErrPathTraversal = errors.New("path traversal attempt detected")
	ErrInvalidPath   = errors.New("invalid path characters")
	ErrPathTooLong   = errors.New("path exceeds maximum length")

	// Valid path segment: lowercase alphanumeric, hyphens, underscores
	validPathSegment = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// normalizePath cleans a path for safe use
// - Strips leading/trailing slashes
// - Collapses multiple slashes (// → /)
// - Rejects path traversal (..)
// - Returns empty string for invalid input
func normalizePath(input string) string {
	if input == "" {
		return ""
	}

	for _, segment := range strings.Split(input, "/") {
		if segment == ".." {
			return ""
		}
	}

	// Use path.Clean to collapse repeated separators and dot segments.
	cleaned := path.Clean(input)

	// Strip leading/trailing slashes
	cleaned = strings.Trim(cleaned, "/")

	return cleaned
}

// validatePathSegment checks a single path segment (e.g., "admin" in "/admin/dashboard")
func validatePathSegment(segment string) error {
	if segment == "" {
		return ErrInvalidPath
	}
	if len(segment) > 64 {
		return ErrPathTooLong
	}
	if segment == "." || segment == ".." {
		return ErrPathTraversal
	}
	if !validPathSegment.MatchString(segment) {
		return ErrInvalidPath
	}
	return nil
}

// validatePath checks an entire path
func validatePath(p string) error {
	if len(p) > 2048 {
		return ErrPathTooLong
	}

	// Check for traversal attempts before normalization
	if strings.Contains(p, "..") {
		return ErrPathTraversal
	}

	// Check each segment
	segments := strings.Split(strings.Trim(p, "/"), "/")
	for _, seg := range segments {
		if seg == "" {
			// Skip empty (from //)
			continue
		}
		if err := validatePathSegment(seg); err != nil {
			return err
		}
	}

	return nil
}

// SafePath normalizes and validates a user-supplied path value (e.g., from config or API).
// Returns the cleaned path and an error if the path contains traversal, invalid characters,
// or exceeds the maximum length. NOT intended for validating raw HTTP request paths —
// use PathSecurityMiddleware for that purpose.
func SafePath(input string) (string, error) {
	if err := validatePath(input); err != nil {
		return "", err
	}
	return normalizePath(input), nil
}

var validFileSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// SafeResourcePath validates a relative file or resource path without changing
// its case or filename punctuation.
func SafeResourcePath(input string) (string, error) {
	if len(input) > 2048 || strings.Contains(input, "\\") {
		return "", ErrPathTraversal
	}
	var segments []string
	for _, segment := range strings.Split(strings.Trim(input, "/"), "/") {
		if segment == "" {
			continue
		}
		if len(segment) > 255 || !validFileSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
		segments = append(segments, segment)
	}
	if len(segments) == 0 {
		return "", ErrInvalidPath
	}
	return strings.Join(segments, "/"), nil
}

// SafeDirPath validates a filesystem directory override and preserves absolute
// paths. Relative paths remain relative to the caller's working directory.
func SafeDirPath(input string) (string, error) {
	if input == "" {
		return "", fmt.Errorf("empty path")
	}
	for _, char := range input {
		if unicode.IsControl(char) {
			return "", ErrInvalidPath
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", ErrPathTraversal
		}
	}
	return filepath.Clean(input), nil
}

// SafeFilePath validates that a user-supplied relative path stays within baseDir.
// It runs SafeResourcePath on userPath, joins with baseDir, resolves both to absolute paths,
// and rejects any result that escapes baseDir (path traversal guard).
func SafeFilePath(baseDir, userPath string) (string, error) {
	safe, err := SafeResourcePath(userPath)
	if err != nil {
		return "", err
	}
	fullPath := filepath.Join(baseDir, safe)
	absPath, err := filepath.Abs(fullPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	if absPath != absBase && !strings.HasPrefix(absPath, absBase+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}
	return absPath, nil
}
