package unserializers

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/spdx/v2/common"
	spdx23 "github.com/spdx/tools-golang/spdx/v2/v2_3"
	"github.com/stretchr/testify/require"

	protospdx "github.com/protobom/protobom/pkg/formats/spdx"
	"github.com/protobom/protobom/pkg/mod"
	"github.com/protobom/protobom/pkg/native"
	"github.com/protobom/protobom/pkg/sbom"
)

func TestSPDXExtRefToProtobomEnum(t *testing.T) {
	s23 := NewSPDX23()
	for _, tc := range []struct {
		sut          spdx.PackageExternalReference
		isIdentifier bool
		expected     sbom.ExternalReference_ExternalReferenceType
		shouldErr    bool
	}{
		// Category: package manager
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: spdx.PackageManagerBower},
			false, sbom.ExternalReference_BOWER, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: spdx.PackageManagerMavenCentral},
			false, sbom.ExternalReference_MAVEN_CENTRAL, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: spdx.PackageManagerNpm},
			false, sbom.ExternalReference_NPM, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: spdx.PackageManagerNuGet},
			false, sbom.ExternalReference_NUGET, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: spdx.PackageManagerPURL},
			true, -1, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPackageManager, RefType: "chacha"},
			false, 0, true,
		},
		// Category: Security
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecurityAdvisory},
			false, sbom.ExternalReference_SECURITY_ADVISORY, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecurityFix},
			false, sbom.ExternalReference_SECURITY_FIX, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecuritySwid},
			false, sbom.ExternalReference_SECURITY_SWID, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecurityUrl},
			false, sbom.ExternalReference_SECURITY_OTHER, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecurityCPE22Type},
			true, -1, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: spdx.SecurityCPE23Type},
			true, -1, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategorySecurity, RefType: "chacha"},
			false, 0, true,
		},
		// Category persistent id
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPersistentId, RefType: spdx.TypePersistentIdGitoid},
			true, -1, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPersistentId, RefType: spdx.TypePersistentIdSwh},
			true, -1, false,
		},
		{
			spdx.PackageExternalReference{Category: spdx.CategoryPersistentId, RefType: "chacha"},
			false, 0, true,
		},
		// TODO(complete this)
	} {
		t.Run(fmt.Sprintf("%s/%s", tc.sut.Category, tc.sut.RefType), func(t *testing.T) {
			res, isIdentifier, err := s23.extRefToProtobomEnum(&tc.sut)
			if tc.shouldErr {
				require.Error(t, err)
				return
			}
			require.Equal(t, tc.isIdentifier, isIdentifier)
			require.Equal(t, tc.expected, res)
		})
	}
}

func TestExtRefTypeToIdentifierType(t *testing.T) {
	s23 := NewSPDX23()
	for _, tc := range []struct {
		sut      string
		expected sbom.SoftwareIdentifierType
	}{
		{spdx.PackageManagerPURL, sbom.SoftwareIdentifierType_PURL},
		{spdx.SecurityCPE23Type, sbom.SoftwareIdentifierType_CPE23},
		{spdx.SecurityCPE22Type, sbom.SoftwareIdentifierType_CPE22},
		{spdx.TypePersistentIdGitoid, sbom.SoftwareIdentifierType_GITOID},
		{spdx.TypePersistentIdSwh, sbom.SoftwareIdentifierType_SWHID},
		{"", sbom.SoftwareIdentifierType_UNKNOWN_IDENTIFIER_TYPE},
	} {
		identifier := s23.extRefTypeToIdentifierType(tc.sut)
		require.Equal(t, tc.expected, identifier)
	}
}

func TestBuildDocumentIdentifier(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		sut   *spdx23.Document
		match func(string) bool
	}{
		{
			name: "normal",
			sut: &spdx23.Document{
				SPDXIdentifier:    "DOCUMENT",
				DocumentNamespace: "https://example.com/document",
			},
			match: func(s string) bool { return s == "https://example.com/document#DOCUMENT" },
		},
		{
			name: "no-namespace",
			sut: &spdx23.Document{
				SPDXIdentifier:    "DOCUMENT",
				DocumentNamespace: "",
			},
			match: func(s string) bool {
				r := regexp.MustCompile(`^https://spdx.org/spdxdocs/protobom-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}#DOCUMENT$`)
				return r.MatchString(s)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			identifier := buildDocumentIdentifier(tc.sut)
			require.True(t, tc.match(identifier), identifier)
		})
	}
}

func TestAnnotationsMod(t *testing.T) {
	opts := &native.UnserializeOptions{
		Mods: map[mod.Mod]struct{}{},
	}
	opts.Mods[mod.SPDX_READ_ANNOTATIONS_TO_PROPERTIES] = struct{}{}

	for _, tc := range []struct {
		name        string
		opts        *native.UnserializeOptions
		spdxPackage *spdx23.Package
		expected    []*sbom.Property
	}{
		{
			name:        "no-annotations",
			opts:        opts,
			spdxPackage: &spdx23.Package{},
			expected:    []*sbom.Property{},
		},
		{
			name: "one-annotation",
			opts: opts,
			spdxPackage: &spdx23.Package{
				Annotations: []spdx23.Annotation{
					{
						Annotator: common.Annotator{
							Annotator:     "protobom - v1.0.0",
							AnnotatorType: "Tool",
						},
						AnnotationDate:    "1970-01-01T00:00:00Z",
						AnnotationType:    "OTHER",
						AnnotationComment: `{"name": "test", "data": "test data"}`,
					},
				},
			},
			expected: []*sbom.Property{
				{
					Name: "test",
					Data: "test data",
				},
			},
		},
		{
			name: "two-annotation",
			opts: opts,
			spdxPackage: &spdx23.Package{
				Annotations: []spdx23.Annotation{
					{
						Annotator: common.Annotator{
							Annotator:     "protobom - v1.0.0",
							AnnotatorType: "Tool",
						},
						AnnotationDate:    "1970-01-01T00:00:00Z",
						AnnotationType:    "OTHER",
						AnnotationComment: `{"name": "test", "data": "test data"}`,
					},
					{
						Annotator: common.Annotator{
							Annotator:     "protobom - v1.0.0",
							AnnotatorType: "Tool",
						},
						AnnotationDate:    "1970-01-01T00:00:00Z",
						AnnotationType:    "OTHER",
						AnnotationComment: `{"name": "second", "data": "test data 2"}`,
					},
				},
			},
			expected: []*sbom.Property{
				{Name: "test", Data: "test data"},
				{Name: "second", Data: "test data 2"},
			},
		},
		{
			name: "invalid-annotation",
			opts: opts,
			spdxPackage: &spdx23.Package{
				Annotations: []spdx23.Annotation{
					{
						Annotator: common.Annotator{
							Annotator:     "protobom - v1.0.0",
							AnnotatorType: "Tool",
						},
						AnnotationDate:    "1970-01-01T00:00:00Z",
						AnnotationType:    "OTHER",
						AnnotationComment: `something else {`,
					},
				},
			},
			expected: []*sbom.Property{},
		},
		{
			name: "other-annotation",
			opts: opts,
			spdxPackage: &spdx23.Package{
				Annotations: []spdx23.Annotation{
					{
						Annotator: common.Annotator{
							Annotator:     "John Doe Sr",
							AnnotatorType: "Person",
						},
						AnnotationDate:    "1970-01-01T00:00:00Z",
						AnnotationType:    "OTHER",
						AnnotationComment: `{"name": "second", "data": "test data 2"}`,
					},
				},
			},
			expected: []*sbom.Property{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := NewSPDX23().packageToNode(tc.opts, tc.spdxPackage)
			require.Len(t, node.Properties, len(tc.expected))
			for i := range node.Properties {
				require.Equal(t, tc.expected[i].Name, node.Properties[i].Name)
				require.Equal(t, tc.expected[i].Data, node.Properties[i].Data)
			}
		})
	}
}

func TestPackageToNodeURLs(t *testing.T) {
	sut := NewSPDX23()
	for _, tc := range []struct {
		name         string
		home, dl     string
		wantHome     string
		wantDownload string
	}{
		{"urls", "https://example.com/", "git+https://example.com/repo@abc123", "https://example.com/", "git+https://example.com/repo@abc123"},
		{"noassertion", protospdx.NOASSERTION, protospdx.NOASSERTION, "", ""},
		{"none", protospdx.NONE, protospdx.NONE, "", ""},
		{"empty", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := sut.packageToNode(&native.UnserializeOptions{}, &spdx23.Package{
				PackageSPDXIdentifier:   "SPDXRef-pkg",
				PackageName:             "pkg",
				PackageHomePage:         tc.home,
				PackageDownloadLocation: tc.dl,
			})
			require.Equal(t, tc.wantHome, n.UrlHome)
			require.Equal(t, tc.wantDownload, n.UrlDownload)
		})
	}
}

// The document's own fields are read into the metadata.
func TestSPDX23UnserializeDocumentFields(t *testing.T) {
	doc, err := NewSPDX23().unserializeDocument(&spdx23.Document{
		SPDXIdentifier:    "DOCUMENT",
		DocumentName:      "a name",
		DocumentNamespace: "https://example.com/doc",
		DocumentComment:   "a document comment",
		CreationInfo:      &spdx23.CreationInfo{Created: "2020-01-02T03:04:05Z"},
	}, &native.UnserializeOptions{})
	require.NoError(t, err)
	require.Equal(t, "https://example.com/doc#DOCUMENT", doc.Metadata.Id)
	require.Equal(t, "a name", doc.Metadata.Name)
	require.Equal(t, "a document comment", doc.Metadata.Comment)
	require.Equal(t, "2020-01-02T03:04:05Z", doc.Metadata.Date.AsTime().Format("2006-01-02T15:04:05Z"))
}

// A file's fields are read into the node, attribution texts included.
func TestSPDX23FileToNode(t *testing.T) {
	n := NewSPDX23().fileToNode(&spdx23.File{
		FileSPDXIdentifier:   "File-1",
		FileName:             "a/file.txt",
		FileComment:          "a comment",
		FileCopyrightText:    "Copyright someone",
		LicenseComments:      "license comments",
		FileTypes:            []string{"TEXT"},
		FileAttributionTexts: []string{"attributed to someone", "and someone else"},
	})
	require.Equal(t, "File-1", n.Id)
	require.Equal(t, sbom.Node_FILE, n.Type)
	require.Equal(t, "a/file.txt", n.Name)
	require.Equal(t, "a comment", n.Comment)
	require.Equal(t, "Copyright someone", n.Copyright)
	require.Equal(t, "license comments", n.LicenseComments)
	require.Equal(t, []string{"TEXT"}, n.FileTypes)
	require.Equal(t, []string{"attributed to someone", "and someone else"}, n.Attribution)

	// A file without attribution texts has an empty list, not a nil one.
	require.Equal(t, []string{}, NewSPDX23().fileToNode(&spdx23.File{FileName: "x"}).Attribution)
}

// A relationship ending in NOASSERTION or NONE names no element, so it
// leaves no edge and no root behind; every other relationship is read.
func TestSPDX23SpecialRelationshipTargets(t *testing.T) {
	doc, err := NewSPDX23().Unserialize(strings.NewReader(`{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": "x", "documentNamespace": "https://example.com/x",
		"creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": ["Tool: test"]},
		"packages": [
			{"name": "a", "SPDXID": "SPDXRef-a", "downloadLocation": "NOASSERTION"},
			{"name": "b", "SPDXID": "SPDXRef-b", "downloadLocation": "NOASSERTION"}
		],
		"relationships": [
			{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-a", "relationshipType": "DESCRIBES"},
			{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "NOASSERTION", "relationshipType": "DESCRIBES"},
			{"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b", "relationshipType": "DEPENDS_ON"},
			{"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "NOASSERTION", "relationshipType": "DEPENDS_ON"},
			{"spdxElementId": "SPDXRef-b", "relatedSpdxElement": "NONE", "relationshipType": "DEPENDS_ON"}
		]
	}`), &native.UnserializeOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, doc.NodeList.RootElements)
	require.Equal(t, []*sbom.Edge{{Type: sbom.Edge_dependsOn, From: "a", To: []string{"b"}}}, doc.NodeList.Edges)
}

func TestSPDX23DescribedByRelationshipSetsRoot(t *testing.T) {
	doc, err := NewSPDX23().Unserialize(strings.NewReader(`{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": "x", "documentNamespace": "https://example.com/x",
		"creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": ["Tool: test"]},
		"packages": [
			{"name": "a", "SPDXID": "SPDXRef-a", "downloadLocation": "NOASSERTION"}
		],
		"relationships": [
			{"spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBED_BY"}
		]
	}`), &native.UnserializeOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, doc.NodeList.RootElements)
	require.Empty(t, doc.NodeList.Edges)
}

// Authors, suppliers and originators come back with their email split off
// the "name (email)" string SPDX 2 states them with.
func TestSPDX23ActorsWithEmails(t *testing.T) {
	doc, err := NewSPDX23().Unserialize(strings.NewReader(`{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": "x", "documentNamespace": "https://example.com/x",
		"creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": [
			"Person: Jane Doe (jane@example.com)", "Organization: Acme ()", "Organization: Example (Europe)", "Tool: test"
		]},
		"packages": [{
			"name": "a", "SPDXID": "SPDXRef-a", "downloadLocation": "NOASSERTION",
			"supplier": "Organization: Acme, Inc. (sales@acme.example)",
			"originator": "Person: Bob Builder (bob@example.com)"
		}, {
			"name": "b", "SPDXID": "SPDXRef-b", "downloadLocation": "NOASSERTION",
			"supplier": "NOASSERTION"
		}]
	}`), &native.UnserializeOptions{}, nil)
	require.NoError(t, err)

	require.Equal(t, []*sbom.Person{
		{Name: "Jane Doe", Email: "jane@example.com"},
		{Name: "Acme", IsOrg: true},
		{Name: "Example (Europe)", IsOrg: true},
	}, doc.Metadata.Authors)

	a := doc.NodeList.GetNodeByID("a")
	require.Equal(t, []*sbom.Person{{Name: "Acme, Inc.", Email: "sales@acme.example", IsOrg: true}}, a.Suppliers)
	require.Equal(t, []*sbom.Person{{Name: "Bob Builder", Email: "bob@example.com"}}, a.Originators)
	require.Empty(t, doc.NodeList.GetNodeByID("b").Suppliers)
}

// A tool creator's version is split off its name when it looks like one,
// the way the SPDX 3 reader does it, and the rest of the name is kept.
func TestSPDX23ToolCreators(t *testing.T) {
	doc, err := NewSPDX23().Unserialize(strings.NewReader(`{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": "x", "documentNamespace": "https://example.com/x",
		"creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": [
			"Tool: trivy-0.42.1", "Tool: protobom-v1.2.3", "Tool: apko (v0.8.0-53-gfaa1b37)",
			"Tool: GitHub.com-Dependency-Graph", "Tool: sigs.k8s.io/bom/pkg/spdx"
		]}
	}`), &native.UnserializeOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, []*sbom.Tool{
		{Name: "trivy", Version: "0.42.1"},
		{Name: "protobom", Version: "v1.2.3"},
		{Name: "apko (v0.8.0-53-gfaa1b37)"},
		{Name: "GitHub.com-Dependency-Graph"},
		{Name: "sigs.k8s.io/bom/pkg/spdx"},
	}, doc.Metadata.Tools)
}
