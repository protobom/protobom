// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/native"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/protobom/protobom/pkg/writer"
)

// TestRoundTripCDXRealDocuments feeds the real-world CycloneDX documents of
// the conformance testdata through a full write/read cycle: each fixture is
// parsed into protobom, written back out as CycloneDX of the same version,
// parsed again, and the two protobom documents are compared with
// Document.Diff. Data the first read cannot capture never reaches the first
// document and is out of scope here: this test is about protobom's CycloneDX
// writer and reader agreeing with each other on real data.
func TestRoundTripCDXRealDocuments(t *testing.T) {
	for _, format := range []formats.Format{
		formats.CDX14JSON,
		formats.CDX15JSON,
		formats.CDX16JSON,
		formats.CDX17JSON,
	} {
		for _, fname := range findFiles(t, format) {
			t.Run(fname, func(t *testing.T) {
				original, err := reader.New().ParseFile(fname)
				require.NoError(t, err)

				var buf bytes.Buffer
				require.NoError(t, writer.New().WriteStreamWithOptions(
					original, &buf, &writer.Options{
						Format:        format,
						RenderOptions: &native.RenderOptions{Indent: 2},
					},
				))

				reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
				require.NoError(t, err)

				if d := original.Diff(reread); d != nil {
					t.Errorf("the document changed in the round trip:\n%s", describeDocumentDiff(d))
				}
			})
		}
	}
}

// TestRoundTripCDXTools writes a document's creation tools and reads them
// back. Protobom writes the legacy tools array, the only form its flat Tool
// type maps onto, and reads that same form back (tools expressed as
// components or services are not read; see docs/tool-representation.md).
func TestRoundTripCDXTools(t *testing.T) {
	for _, format := range []formats.Format{
		formats.CDX14JSON,
		formats.CDX15JSON,
		formats.CDX16JSON,
		formats.CDX17JSON,
	} {
		t.Run(string(format), func(t *testing.T) {
			original := &sbom.Document{
				Metadata: &sbom.Metadata{
					Id: "urn:uuid:11111111-2222-3333-4444-555555555555",
					Tools: []*sbom.Tool{
						{Vendor: "Anchore", Name: "syft", Version: "0.96.0"},
						{Name: "unversioned-tool"},
					},
				},
				NodeList: &sbom.NodeList{
					Nodes: []*sbom.Node{
						{Id: "root", Type: sbom.Node_PACKAGE, Name: "a package"},
					},
					Edges:        []*sbom.Edge{},
					RootElements: []string{"root"},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, writer.New().WriteStreamWithOptions(
				original, &buf, &writer.Options{
					Format:        format,
					RenderOptions: &native.RenderOptions{Indent: 2},
				},
			))

			reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)

			require.Equal(t, original.Metadata.Tools, reread.Metadata.Tools)
		})
	}
}

// TestRoundTripCDXAuthors writes a document's authors and reads them back.
// A CycloneDX author is an organizational contact holding only name, email
// and phone, so those fields survive; a person's URL, org flag and contacts
// have nowhere to go and are dropped on write. From 1.6 the BOM has a
// manufacturer, where an author that is an organization goes whole: it
// reads back first, its email on a contact.
func TestRoundTripCDXAuthors(t *testing.T) {
	for _, format := range []formats.Format{
		formats.CDX14JSON,
		formats.CDX15JSON,
		formats.CDX16JSON,
		formats.CDX17JSON,
	} {
		t.Run(string(format), func(t *testing.T) {
			original := &sbom.Document{
				Metadata: &sbom.Metadata{
					Id: "urn:uuid:11111111-2222-3333-4444-555555555555",
					Authors: []*sbom.Person{
						{Name: "Jane Doe", Email: "jane@example.com", Phone: "555-1234"},
						{Name: "Acme Inc", IsOrg: true, Email: "sbom@acme.example", Url: "https://acme.example"},
					},
				},
				NodeList: &sbom.NodeList{
					Nodes: []*sbom.Node{
						{Id: "root", Type: sbom.Node_PACKAGE, Name: "a package"},
					},
					Edges:        []*sbom.Edge{},
					RootElements: []string{"root"},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, writer.New().WriteStreamWithOptions(
				original, &buf, &writer.Options{
					Format:        format,
					RenderOptions: &native.RenderOptions{Indent: 2},
				},
			))

			reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)

			want := []*sbom.Person{
				{Name: "Jane Doe", Email: "jane@example.com", Phone: "555-1234"},
				// TODO(degradation): the URL and the org flag cannot be
				// stated on a CycloneDX author contact.
				{Name: "Acme Inc", Email: "sbom@acme.example"},
			}
			if format == formats.CDX16JSON || format == formats.CDX17JSON {
				want = []*sbom.Person{
					{
						Name: "Acme Inc", IsOrg: true, Url: "https://acme.example",
						Contacts: []*sbom.Person{{Email: "sbom@acme.example"}},
					},
					{Name: "Jane Doe", Email: "jane@example.com", Phone: "555-1234"},
				}
			}
			require.Len(t, reread.Metadata.Authors, len(want))
			for i := range want {
				require.True(t, proto.Equal(want[i], reread.Metadata.Authors[i]), "author %d: %v", i, reread.Metadata.Authors[i])
			}
		})
	}
}

// TestRoundTripCDXManufacturer writes a node's originators and reads them
// back. From 1.6 a component has a manufacturer, the organization that
// created it, and authors, the people: the first originator that is an
// organization goes to the first, whole, and the others to the second.
// An organization that states an email and names no contact gets a
// contact carrying it. Before 1.6 a component has neither field, only an
// author string, which states the first originator by name and email.
func TestRoundTripCDXManufacturer(t *testing.T) {
	for _, tc := range []struct {
		format formats.Format
		want   []*sbom.Person
	}{
		// TODO(degradation): before 1.6 only the first originator is
		// written, as the author string, and its organization flag, URL and
		// contacts are lost.
		{formats.CDX15JSON, []*sbom.Person{
			{Name: "Jane Doe", Email: "jane@example.com"},
		}},
		{formats.CDX16JSON, []*sbom.Person{
			{
				Name: "Acme Inc", IsOrg: true, Url: "https://acme.example",
				Contacts: []*sbom.Person{{Email: "security@acme.example"}},
			},
			{Name: "Jane Doe", Email: "jane@example.com"},
		}},
	} {
		t.Run(string(tc.format), func(t *testing.T) {
			original := &sbom.Document{
				Metadata: &sbom.Metadata{
					Id: "urn:uuid:11111111-2222-3333-4444-555555555555",
				},
				NodeList: &sbom.NodeList{
					Nodes: []*sbom.Node{
						{
							Id:   "root",
							Type: sbom.Node_PACKAGE,
							Name: "a package",
							Originators: []*sbom.Person{
								{Name: "Jane Doe", Email: "jane@example.com"},
								{Name: "Acme Inc", IsOrg: true, Email: "security@acme.example", Url: "https://acme.example"},
							},
						},
					},
					Edges:        []*sbom.Edge{},
					RootElements: []string{"root"},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, writer.New().WriteStreamWithOptions(
				original, &buf, &writer.Options{
					Format:        tc.format,
					RenderOptions: &native.RenderOptions{Indent: 2},
				},
			))

			reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)

			root := reread.NodeList.GetNodeByID("root")
			require.NotNil(t, root)
			require.Len(t, root.Originators, len(tc.want))
			for i := range tc.want {
				require.True(t, proto.Equal(tc.want[i], root.Originators[i]), "originator %d: %v", i, root.Originators[i])
			}
		})
	}
}

// TestRoundTripCDXSupplier writes a node's suppliers and reads them back.
// CycloneDX holds a single supplier, an organizational entity: the first
// supplier survives with its name, URL and contacts, comes back marked as
// an organization, and its own email and phone are dropped, as the entity
// has no fields for them and this one names a contact.
func TestRoundTripCDXSupplier(t *testing.T) {
	for _, format := range []formats.Format{
		formats.CDX14JSON,
		formats.CDX15JSON,
		formats.CDX16JSON,
		formats.CDX17JSON,
	} {
		t.Run(string(format), func(t *testing.T) {
			original := &sbom.Document{
				Metadata: &sbom.Metadata{
					Id: "urn:uuid:11111111-2222-3333-4444-555555555555",
				},
				NodeList: &sbom.NodeList{
					Nodes: []*sbom.Node{
						{
							Id:   "root",
							Type: sbom.Node_PACKAGE,
							Name: "a package",
							Suppliers: []*sbom.Person{
								{
									Name:  "Jane Doe",
									Email: "jane@example.com",
									Phone: "555-1234",
									Url:   "https://jane.example.com",
									Contacts: []*sbom.Person{
										{Name: "Support", Email: "support@example.com"},
									},
								},
								{Name: "Second Supplier", IsOrg: true},
							},
						},
					},
					Edges:        []*sbom.Edge{},
					RootElements: []string{"root"},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, writer.New().WriteStreamWithOptions(
				original, &buf, &writer.Options{
					Format:        format,
					RenderOptions: &native.RenderOptions{Indent: 2},
				},
			))

			reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)

			root := reread.NodeList.GetNodeByID("root")
			require.NotNil(t, root)
			require.Equal(t, []*sbom.Person{
				// TODO(degradation): only the first supplier is written, a
				// person supplier comes back as an organization, and its
				// own email and phone cannot be stated on the entity.
				{
					Name:  "Jane Doe",
					IsOrg: true,
					Url:   "https://jane.example.com",
					Contacts: []*sbom.Person{
						{Name: "Support", Email: "support@example.com"},
					},
				},
			}, root.Suppliers)
		})
	}
}

// TestRoundTripCDXDocumentName pins where the names go: the root node keeps
// its own name through the cycle, and the document name is dropped, as
// CycloneDX has no field for it.
// TODO(degradation): a future mod could preserve the document name, for
// example as a namespaced metadata property.
func TestRoundTripCDXDocumentName(t *testing.T) {
	for _, format := range []formats.Format{
		formats.CDX14JSON,
		formats.CDX15JSON,
		formats.CDX16JSON,
		formats.CDX17JSON,
	} {
		t.Run(string(format), func(t *testing.T) {
			original := &sbom.Document{
				Metadata: &sbom.Metadata{
					Id:   "urn:uuid:11111111-2222-3333-4444-555555555555",
					Name: "acme-product-sbom",
				},
				NodeList: &sbom.NodeList{
					Nodes: []*sbom.Node{
						{Id: "root", Type: sbom.Node_PACKAGE, Name: "acme-app", Version: "1.0.0"},
					},
					Edges:        []*sbom.Edge{},
					RootElements: []string{"root"},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, writer.New().WriteStreamWithOptions(
				original, &buf, &writer.Options{
					Format:        format,
					RenderOptions: &native.RenderOptions{Indent: 2},
				},
			))

			reread, err := reader.New().ParseStream(bytes.NewReader(buf.Bytes()))
			require.NoError(t, err)

			root := reread.NodeList.GetNodeByID("root")
			require.NotNil(t, root)
			require.Equal(t, "acme-app", root.Name, "the root node must keep its own name")
			require.Empty(t, reread.Metadata.Name, "the document name has no CycloneDX field")
		})
	}
}

// maxDiffItems caps how many entries of each kind a diff description lists.
const maxDiffItems = 10

// describeDocumentDiff renders a DocumentDiff in a compact form for test
// failure messages.
func describeDocumentDiff(d *sbom.DocumentDiff) string {
	compact := prototext.MarshalOptions{Multiline: false}
	var b strings.Builder

	if d.Metadata != nil {
		fmt.Fprintf(&b, "metadata changes (%d):\n", d.Metadata.DiffCount)
		fmt.Fprintf(&b, "  added: %s\n", compact.Format(d.Metadata.Added))
		fmt.Fprintf(&b, "  removed: %s\n", compact.Format(d.Metadata.Removed))
	}

	nld := d.NodeList
	if nld == nil {
		return b.String()
	}

	fmt.Fprintf(&b, "nodes: %d added, %d removed, %d modified\n",
		len(nld.Added), len(nld.Removed), len(nld.Modified))
	for i, n := range nld.Added {
		if i == maxDiffItems {
			fmt.Fprintf(&b, "  ... %d more\n", len(nld.Added)-maxDiffItems)
			break
		}
		fmt.Fprintf(&b, "  + %s (%s)\n", n.Id, n.Name)
	}
	for i, n := range nld.Removed {
		if i == maxDiffItems {
			fmt.Fprintf(&b, "  ... %d more\n", len(nld.Removed)-maxDiffItems)
			break
		}
		fmt.Fprintf(&b, "  - %s (%s)\n", n.Id, n.Name)
	}
	for i, nd := range nld.Modified {
		if i == maxDiffItems {
			fmt.Fprintf(&b, "  ... %d more\n", len(nld.Modified)-maxDiffItems)
			break
		}
		fmt.Fprintf(&b, "  ~ %s (%d changes)\n", nd.Node1.Id, nd.DiffCount)
		fmt.Fprintf(&b, "      added: %s\n", compact.Format(nd.Added))
		fmt.Fprintf(&b, "      removed: %s\n", compact.Format(nd.Removed))
	}

	fmt.Fprintf(&b, "edges: %d added, %d removed\n", len(nld.EdgesAdded), len(nld.EdgesRemoved))
	for i, e := range nld.EdgesAdded {
		if i == maxDiffItems {
			fmt.Fprintf(&b, "  ... %d more\n", len(nld.EdgesAdded)-maxDiffItems)
			break
		}
		fmt.Fprintf(&b, "  + %s -[%s]-> %s\n", e.From, e.Type, strings.Join(e.To, ", "))
	}
	for i, e := range nld.EdgesRemoved {
		if i == maxDiffItems {
			fmt.Fprintf(&b, "  ... %d more\n", len(nld.EdgesRemoved)-maxDiffItems)
			break
		}
		fmt.Fprintf(&b, "  - %s -[%s]-> %s\n", e.From, e.Type, strings.Join(e.To, ", "))
	}

	if len(nld.RootElementsAdded) > 0 || len(nld.RootElementsRemoved) > 0 {
		fmt.Fprintf(&b, "root elements: +%v -%v\n", nld.RootElementsAdded, nld.RootElementsRemoved)
	}

	return b.String()
}
