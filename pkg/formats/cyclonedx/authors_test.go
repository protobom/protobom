// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package cyclonedx

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseAuthor(t *testing.T) {
	for in, want := range map[string][2]string{
		"":                                       {"", ""},
		"Jane Author":                            {"Jane Author", ""},
		"  Jane Author  ":                        {"Jane Author", ""},
		"Jane Author <jane@example.com>":         {"Jane Author", "jane@example.com"},
		"Jane Author<jane@example.com>":          {"Jane Author", "jane@example.com"},
		"<jane@example.com>":                     {"", "jane@example.com"},
		"Jane Author <>":                         {"Jane Author <>", ""},
		"Jane Author <https://example.com/jane>": {"Jane Author <https://example.com/jane>", ""},
		"Jane Author <jane@example.com> (blog)":  {"Jane Author <jane@example.com> (blog)", ""},
		"Jane >Author<":                          {"Jane >Author<", ""},
	} {
		name, email := ParseAuthor(in)
		require.Equal(t, want, [2]string{name, email}, "parsing %q", in)
	}
}

func TestFormatAuthor(t *testing.T) {
	for want, in := range map[string][2]string{
		"":                               {"", ""},
		"Jane Author":                    {"Jane Author", ""},
		"Jane Author <jane@example.com>": {"Jane Author", "jane@example.com"},
		"<jane@example.com>":             {"", "jane@example.com"},
	} {
		require.Equal(t, want, FormatAuthor(in[0], in[1]))
	}
}

func TestAuthorRoundTrip(t *testing.T) {
	for _, in := range []string{"Jane Author", "Jane Author <jane@example.com>", "<jane@example.com>"} {
		require.Equal(t, in, FormatAuthor(ParseAuthor(in)))
	}
}
