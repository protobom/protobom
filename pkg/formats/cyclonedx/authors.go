// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package cyclonedx

import "strings"

// ParseAuthor takes apart the author string of a CycloneDX component, which
// CycloneDX 1.2 to 1.5 state as free text and 1.6 deprecated in favor of the
// authors list. Generators conventionally write it as "Name <email>".
//
// The angle brackets are taken as an email only when they end the string and
// hold an "@", so a name followed by a bracketed word or address that is not
// an email is kept whole.
func ParseAuthor(author string) (name, email string) {
	author = strings.TrimSpace(author)
	if !strings.HasSuffix(author, ">") {
		return author, ""
	}
	open := strings.LastIndex(author, "<")
	if open < 0 {
		return author, ""
	}
	inner := strings.TrimSpace(author[open+1 : len(author)-1])
	if !strings.Contains(inner, "@") {
		return author, ""
	}
	return strings.TrimSpace(author[:open]), inner
}

// FormatAuthor is the inverse of ParseAuthor: it states a name and an email
// as the "Name <email>" author string of a CycloneDX component.
func FormatAuthor(name, email string) string {
	switch {
	case email == "":
		return name
	case name == "":
		return "<" + email + ">"
	default:
		return name + " <" + email + ">"
	}
}
