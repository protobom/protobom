// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package unserializers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/protobom/protobom/pkg/sbom"
)

// TestUnserializeComponentAuthor checks the reading of the component author
// string CycloneDX 1.2 to 1.5 states, which 1.6 deprecated for the authors
// list. It is read as an originator, and the "Name <email>" form is taken
// apart the way the authors list states them.
func TestUnserializeComponentAuthor(t *testing.T) {
	for name, tc := range map[string]struct {
		component string
		expected  []*sbom.Person
	}{
		"none": {`{"type": "library", "bom-ref": "a", "name": "a"}`, []*sbom.Person{}},
		"name only": {
			`{"type": "library", "bom-ref": "a", "name": "a", "author": "Jane Author"}`,
			[]*sbom.Person{{Name: "Jane Author"}},
		},
		"name and email": {
			`{"type": "library", "bom-ref": "a", "name": "a", "author": "Jane Author <jane@example.com>"}`,
			[]*sbom.Person{{Name: "Jane Author", Email: "jane@example.com"}},
		},
		"email only": {
			`{"type": "library", "bom-ref": "a", "name": "a", "author": "<jane@example.com>"}`,
			[]*sbom.Person{{Email: "jane@example.com"}},
		},
		"blank": {`{"type": "library", "bom-ref": "a", "name": "a", "author": "  "}`, []*sbom.Person{}},
		"with the authors list": {
			`{"type": "library", "bom-ref": "a", "name": "a", "author": "Jane Author",
			 "authors": [{"name": "John Writer", "email": "john@example.com"}]}`,
			[]*sbom.Person{{Name: "John Writer", Email: "john@example.com"}, {Name: "Jane Author"}},
		},
		"repeated by the authors list": {
			`{"type": "library", "bom-ref": "a", "name": "a", "author": "Jane Author <jane@example.com>",
			 "authors": [{"name": "Jane Author", "email": "jane@example.com"}]}`,
			[]*sbom.Person{{Name: "Jane Author", Email: "jane@example.com"}},
		},
		"publisher and group are not originators": {
			`{"type": "library", "bom-ref": "a", "name": "a", "publisher": "Pubco", "group": "org.example"}`,
			[]*sbom.Person{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			data := `{"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1, "components": [` + tc.component + `]}`
			cdxu := NewCDX("1.4", cdxUnserializerTestEncoding)
			doc, err := cdxu.Unserialize(strings.NewReader(data), nil, nil)
			require.NoError(t, err)
			require.Equal(t, tc.expected, doc.NodeList.GetNodeByID("a").Originators)
		})
	}
}
