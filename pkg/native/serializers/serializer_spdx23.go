package serializers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/spdx/v2/common"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"

	protospdx "github.com/protobom/protobom/pkg/formats/spdx"
	"github.com/protobom/protobom/pkg/licenselist"
	"github.com/protobom/protobom/pkg/mod"
	"github.com/protobom/protobom/pkg/native"
	"github.com/protobom/protobom/pkg/sbom"
)

var _ native.Serializer = &SPDX23{}

// SPDX23 serializes protobom documents to SPDX 2.3 in JSON encoding.
//
// The document namespace is taken from the protobom document identifier, so
// a document read from SPDX 2 and written again keeps its namespace. SPDX 2.3
// asks for a new namespace for every modified version of a document, so
// callers that change a document they read should reset its Metadata.Id (or
// set a new one) before writing it.
type SPDX23 struct{}

type SPDX23Options struct {
	// Deprecated: FailOnInvalidDocIdFragment makes the serializer return an
	// error if the document ID has a fragment but it is not set to
	// "SPDXRef-Document".
	FailOnInvalidDocIdFragment bool

	// GenerateDocumentID causes the serializer to generate a non-deterministic
	// document ID when a protobom doesn't have one defined.
	GenerateDocumentID bool

	// FailOnMultipleLicenses causes the SPDX serializer to fail when rendering
	// a protobom with multiple licenses defined when set to true. When false,
	// the SPDX License Declared field will be populated with a license expression
	// formed by joining the licenses with the operator defined in LicenseExpressionOperator
	// (defaults to OR).
	FailOnMultipleLicenses bool

	// LicenseExpressionOperator is the logical operator used to form an SPDX
	// license expression when a protobom node has more than one license,
	// "AND" or "OR". Licenses that are compound expressions themselves are
	// wrapped in parentheses so each keeps its meaning.
	LicenseExpressionOperator string
}

// Validate returns an error if the SPDX options are invalid
func (o *SPDX23Options) Validate() error {
	if o.LicenseExpressionOperator != licenselist.OperatorOR && o.LicenseExpressionOperator != licenselist.OperatorAND {
		return fmt.Errorf("invalid LicenseExpressionOperator, must be '%s' or '%s'", licenselist.OperatorOR, licenselist.OperatorAND)
	}
	return nil
}

var DefaultSPDX23Options = SPDX23Options{
	FailOnInvalidDocIdFragment: false,
	FailOnMultipleLicenses:     false,
	GenerateDocumentID:         true,
	LicenseExpressionOperator:  licenselist.OperatorOR,
}

const spdxOther = "OTHER"

func NewSPDX23() *SPDX23 {
	return &SPDX23{}
}

func (s *SPDX23) Render(doc any, wr io.Writer, o *native.RenderOptions, _ any) error {
	// TODO: add support for XML
	encoder := json.NewEncoder(wr)
	encoder.SetIndent("", strings.Repeat(" ", o.Indent))
	spdxDoc, ok := doc.(*spdx.Document)
	if !ok {
		return errors.New("unable to cast doc as spdx.Document")
	}
	if err := encoder.Encode(spdxDoc); err != nil {
		return fmt.Errorf("encoding sbom to stream: %w", err)
	}

	return nil
}

// spdxDocumentFragments are the fragments a protobom document identifier may
// carry and still be used as an SPDX namespace. "SPDXRef-DOCUMENT" is the SPDX
// identifier of every SPDX 2 document, and "DOCUMENT" is how the SPDX 2
// unserializers write it into the protobom identifier, since the SPDX library
// they use drops the "SPDXRef-" prefix.
var spdxDocumentFragments = []string{"SPDXRef-" + protospdx.DOCUMENT, protospdx.DOCUMENT}

// spdxNamespaceFromProtobomID parses the protobom identifier and returns a string
// suitable to use as an SPDX namespace. In SPDX, the namespace is what uniquely
// identifies the document's elements on the Internet. The document SPDX identifier
// is always set to "SPDXRef-DOCUMENT", so an identifier ending in that fragment,
// or in the "DOCUMENT" fragment the SPDX 2 unserializers produce, keeps its
// namespace across a read and write cycle. A caller that modifies the document
// in between should reset the identifier, since SPDX 2.3 wants a new namespace
// for each modified version of a document.
//
// For more info see
// https://spdx.github.io/spdx-spec/v2.3/document-creation-information/#63-spdx-identifier-field
// https://spdx.github.io/spdx-spec/v2.3/document-creation-information/#65-spdx-document-namespace-field
func spdxNamespaceFromProtobomID(opts SPDX23Options, protoId string) (spdxId string, err error) {
	// If the namespace is empty and the option is set, generate an SPDX
	// identifier for the document when missing
	if protoId == "" {
		if opts.GenerateDocumentID {
			return "https://spdx.org/spdxdocs/protobom/" + uuid.NewString(), nil
		} else {
			return "", fmt.Errorf("unable to generate namespace, document ID is blank")
		}
	}

	// Parse the identifier to understand if we can use it as the SPDX
	// namespace. Only full URIs can be used as namespaces triming any
	// fragment at the end.
	u, err := url.Parse(protoId)
	if err != nil || u.Scheme == "" || (u.Fragment != "" && !slices.Contains(spdxDocumentFragments, u.Fragment)) {
		// If the document identifier is not full URI, generate a
		// deterministic URN
		//nolint:nilerr
		return fmt.Sprintf(
			`urn:uuid:%s`, uuid.NewSHA1(
				uuid.MustParse(sbom.NamespaceUUID), []byte(protoId),
			).String(),
		), nil
	}

	// At this point we've verified the protobom document ID is a URI and its
	// fragment is blank or names the SPDX document, so what precedes the
	// fragment is the SPDX namespace.
	namespace, _, _ := strings.Cut(protoId, "#")
	return namespace, nil
}

// Serialize takes a protobom and returns an SPDX 2.3 struct
func (s *SPDX23) Serialize(bom *sbom.Document, serializeopts *native.SerializeOptions, rawopts any) (any, error) {
	if bom == nil {
		return nil, errors.New("document is nil, unable to serialize to SPDX 2.3")
	}
	if bom.Metadata == nil {
		return nil, errors.New("document metadata is nil, unable to serialize to SPDX 2.3")
	}

	opts := DefaultSPDX23Options
	if rawopts != nil {
		var ok bool
		if opts, ok = rawopts.(SPDX23Options); !ok {
			return nil, fmt.Errorf("error casting SPDX 2.3 options")
		}
	}

	// Validate the options
	if err := opts.Validate(); err != nil {
		return nil, fmt.Errorf("validating spdx 2.3 options: %w", err)
	}

	ns, err := spdxNamespaceFromProtobomID(opts, bom.Metadata.Id)
	if err != nil {
		return nil, fmt.Errorf("serializing SPDX namespace: %w", err)
	}

	// The document is dated when the protobom says it was created, so a
	// document read and written again keeps its date. One that says nothing
	// is dated now.
	created := time.Now()
	if bom.Metadata.Date != nil {
		created = bom.Metadata.Date.AsTime()
	}

	doc := &spdx.Document{
		SPDXVersion:       spdx.Version,
		DataLicense:       spdx.DataLicense,
		SPDXIdentifier:    protospdx.DOCUMENT,
		DocumentName:      bom.Metadata.Name,
		DocumentNamespace: ns,
		DocumentComment:   bom.Metadata.Comment,

		CreationInfo: &spdx.CreationInfo{
			// The version of the License List the embedded data comes
			// from, in the major.minor form SPDX 2 states it in.
			LicenseListVersion: licenselist.ShortVersion(),
			Creators: []spdx.Creator{
				// Register protobom as one of the document creation tools,
				// with the version of the protobom module rather than that
				// of the program embedding it.
				{
					Creator:     protobomToolName(),
					CreatorType: protospdx.Tool,
				},
			},

			Created: created.UTC().Format(time.RFC3339),
			// CreatorComment: bom.Metadata.... /// TODO(puerco): Missing in the proto
		},
	}

	for _, t := range bom.Metadata.Tools {
		// The document already credits protobom above, so an entry for it
		// read from an earlier document, of any version, is not repeated.
		if isProtobomTool(t.Name, t.Version) {
			continue
		}

		// SPDX writes a creator as its name, so a tool or an author without
		// one cannot be written: tools-golang refuses to encode the empty
		// string, which would fail the whole document.
		if t.GetName() == "" {
			continue
		}

		// TODO(degradation): SPDX is prescriptive on how this field is structured
		// it is a tool identifier word separated from the version with a dash.
		// We should transform the field value
		// Ref: https://spdx.github.io/spdx-spec/v2.3/document-creation-information/#68-creator-field
		name := t.Name
		if t.Version != "" {
			name = fmt.Sprintf("%s-%s", t.Name, t.Version)
		}

		// TODO(degradation): Tool vendor gets lost here

		doc.CreationInfo.Creators = append(doc.CreationInfo.Creators, spdx.Creator{
			Creator:     name,
			CreatorType: protospdx.Tool,
		})
	}

	for _, a := range bom.Metadata.Authors {
		if a.GetName() == "" {
			continue
		}

		// TODO(degradation): SPDX is prescriptive on how this field is structured:
		// it is an Author (person or org) identifier word and an optional email field in parentheses.
		// We should transform the field value
		// Ref: https://spdx.github.io/spdx-spec/v2.3/document-creation-information/#68-creator-field
		ctrType := protospdx.Person
		name := a.Name

		if a.IsOrg {
			ctrType = protospdx.Organization
		}

		if a.Email != "" {
			name = fmt.Sprintf("%s (%s)", a.Name, a.Email)
		}

		doc.CreationInfo.Creators = append(doc.CreationInfo.Creators, spdx.Creator{
			Creator:     name,
			CreatorType: ctrType,
		})
	}

	packages, err := s.buildPackages(serializeopts, opts, bom)
	if err != nil {
		return nil, fmt.Errorf("building SPDX packages: %w", err)
	}

	files, err := buildFiles(bom)
	if err != nil {
		return nil, fmt.Errorf("building SPDX file list: %w", err)
	}

	rels, err := buildRelationships(bom)
	if err != nil {
		return nil, fmt.Errorf("building relationships: %w", err)
	}

	for _, id := range bom.NodeList.RootElements {
		rels = append(rels, &spdx.Relationship{
			RefA:                common.MakeDocElementID("", protospdx.DOCUMENT),
			RefB:                common.MakeDocElementID("", id),
			Relationship:        common.TypeRelationshipDescribe,
			RelationshipComment: "",
		})
	}

	// TODO(puerco): Files in packages
	// TODO(puerco): Package verification data

	doc.Packages = packages
	doc.Files = files
	doc.Relationships = rels

	return doc, nil
}

func buildRelationships(bom *sbom.Document) ([]*spdx.Relationship, error) { //nolint:unparam
	relationships := []*spdx.Relationship{}
	for _, e := range bom.NodeList.Edges {
		for _, dest := range e.To {
			rel := spdx.Relationship{
				RefA:         common.MakeDocElementID("", e.From),
				RefB:         common.MakeDocElementID("", dest),
				Relationship: edgeTypeToSPDXRel(e.Type),
				// RelationshipComment: "",
			}
			relationships = append(relationships, &rel)
		}
	}
	return relationships, nil
}

func buildFiles(bom *sbom.Document) ([]*spdx.File, error) { //nolint:unparam
	files := []*spdx.File{}
	for _, node := range bom.NodeList.Nodes {
		if node.Type == sbom.Node_PACKAGE {
			continue
		}

		f := spdx.File{
			FileName:           node.Name,
			FileSPDXIdentifier: common.ElementID(node.Id),
			FileTypes:          node.FileTypes,
			Checksums:          []common.Checksum{},
			LicenseConcluded:   node.LicenseConcluded,
			LicenseInfoInFiles: append([]string{}, node.Licenses...),
			LicenseComments:    node.LicenseComments,
			FileCopyrightText:  strings.TrimSpace(node.Copyright),
			FileComment:        node.Comment,
			// FileNotice:           node.File, // Missing?
			FileAttributionTexts: node.Attribution,
			Annotations:          []v2_3.Annotation{},
		}

		if f.FileCopyrightText == "" {
			f.FileCopyrightText = protospdx.NONE
		}

		// The hashes are a map, so they are written in the order of their
		// algorithm values to keep the output the same from one run to the
		// next.
		for _, algo := range slices.Sorted(maps.Keys(node.Hashes)) {
			spdxAlgo := sbom.HashAlgorithm(algo).ToSPDX()
			if spdxAlgo == "" {
				// TODO(degradation): Data loss. How do we handle more algos?
				continue
			}
			f.Checksums = append(f.Checksums, common.Checksum{
				Algorithm: spdxAlgo,
				Value:     node.Hashes[algo],
			})
		}
		files = append(files, &f)
	}
	return files, nil
}

func (s *SPDX23) buildPackages(
	serializeopts *native.SerializeOptions, spdxopts SPDX23Options, bom *sbom.Document,
) ([]*spdx.Package, error) {
	packages := []*spdx.Package{}

	for _, node := range bom.NodeList.Nodes {
		// Fail when multiple licenses are defined and the serializer is not configured to
		// join them in an axpression
		if len(node.Licenses) > 1 && spdxopts.FailOnMultipleLicenses {
			return nil, fmt.Errorf(
				"node %q has multiple licenses (and FailOnMultipleLicenses is set to true)", node.Id,
			)
		}

		if node.Type == sbom.Node_FILE {
			continue
		}

		// Licenses that are compound expressions themselves are bracketed
		// so the joined expression keeps the meaning of each.
		declared, err := licenselist.JoinLicenses(node.Licenses, spdxopts.LicenseExpressionOperator)
		if err != nil {
			return nil, fmt.Errorf("node %q: joining declared licenses: %w", node.Id, err)
		}

		p := spdx.Package{
			IsUnpackaged:          false,
			PackageName:           node.Name,
			PackageSPDXIdentifier: common.ElementID(node.Id),
			PackageVersion:        node.Version,
			PackageFileName:       node.FileName,
			// PackageSupplier:             &common.Supplier{},
			// PackageOriginator:           &common.Originator{},
			PackageDownloadLocation:     node.UrlDownload,
			PackageChecksums:            []common.Checksum{},
			PackageHomePage:             node.UrlHome,
			PackageSourceInfo:           node.SourceInfo,
			PackageLicenseConcluded:     node.LicenseConcluded,
			PackageLicenseDeclared:      declared,
			PackageLicenseInfoFromFiles: []string{},
			PackageLicenseComments:      node.LicenseComments,
			PackageCopyrightText:        strings.TrimSpace(node.Copyright),
			PackageSummary:              node.Summary,
			PackageDescription:          node.Description,
			PackageComment:              node.Comment,
			PackageExternalReferences:   []*v2_3.PackageExternalReference{},
			PackageAttributionTexts:     node.Attribution,
			// PrimaryPackagePurpose:     node.PrimaryPurpose,
			Annotations: []v2_3.Annotation{},

			// The files field may never be used... Or should it?
			// We are mirroring the protbom graph in the SPDX relationship
			// structure so they don't need to be added here and
			// the resulting document is still valid.
			//
			// There may be tools that rely on files added in the list so
			// at some point we may need to think of supporting this as an
			// option.
			// Files:                       []*v2_3.File{},
		}

		if len(node.PrimaryPurpose) > 0 && (node.PrimaryPurpose[0] != sbom.Purpose_UNKNOWN_PURPOSE) {
			// Allowed values: APPLICATION, FRAMEWORK, LIBRARY, CONTAINER, OPERATING-SYSTEM, DEVICE, FIRMWARE, SOURCE, ARCHIVE, FILE, INSTALL, OTHER

			// TODO(degradation): Multiple PrimaryPurpose in protobom.Node, but spdx.Package only allows single PrimaryPackagePurpose so we are using the first
			switch node.PrimaryPurpose[0] {
			case sbom.Purpose_APPLICATION, sbom.Purpose_EXECUTABLE:
				p.PrimaryPackagePurpose = "APPLICATION"
			case sbom.Purpose_FRAMEWORK:
				p.PrimaryPackagePurpose = "FRAMEWORK"
			case sbom.Purpose_LIBRARY, sbom.Purpose_MODULE:
				p.PrimaryPackagePurpose = "LIBRARY"
			case sbom.Purpose_CONTAINER:
				p.PrimaryPackagePurpose = "CONTAINER"
			case sbom.Purpose_OPERATING_SYSTEM:
				p.PrimaryPackagePurpose = "OPERATING-SYSTEM"
			case sbom.Purpose_DEVICE, sbom.Purpose_DEVICE_DRIVER:
				p.PrimaryPackagePurpose = "DEVICE"
			case sbom.Purpose_FIRMWARE:
				p.PrimaryPackagePurpose = "FIRMWARE"
			case sbom.Purpose_SOURCE, sbom.Purpose_PATCH:
				p.PrimaryPackagePurpose = "SOURCE"
			case sbom.Purpose_ARCHIVE:
				p.PrimaryPackagePurpose = "ARCHIVE"
			case sbom.Purpose_FILE:
				p.PrimaryPackagePurpose = "FILE"
			case sbom.Purpose_INSTALL:
				p.PrimaryPackagePurpose = "INSTALL"
			case sbom.Purpose_OTHER, sbom.Purpose_DATA, sbom.Purpose_BOM,
				sbom.Purpose_CONFIGURATION, sbom.Purpose_DOCUMENTATION,
				sbom.Purpose_EVIDENCE, sbom.Purpose_MANIFEST, sbom.Purpose_REQUIREMENT,
				sbom.Purpose_SPECIFICATION, sbom.Purpose_TEST,
				sbom.Purpose_MACHINE_LEARNING_MODEL, sbom.Purpose_MODEL,
				sbom.Purpose_PLATFORM:
				p.PrimaryPackagePurpose = "OTHER"
			default:
				// TODO(degradation): Non-matching primary purpose to component type mapping
				if true { // temp workaround in favor of adding a lint tag
					break
				}
			}
		}

		// conversion to UTC is needed as SPDX requires UTC dates
		if node.ReleaseDate != nil {
			p.ReleaseDate = node.ReleaseDate.AsTime().UTC().Format(time.RFC3339)
		}

		if node.BuildDate != nil {
			p.BuiltDate = node.BuildDate.AsTime().UTC().Format(time.RFC3339)
		}

		if node.ValidUntilDate != nil {
			p.ValidUntilDate = node.ValidUntilDate.AsTime().UTC().Format(time.RFC3339)
		}

		if p.PackageDownloadLocation == "" {
			p.PackageDownloadLocation = protospdx.NOASSERTION
		}

		// The hashes and identifiers are maps, so they are written in the
		// order of their keys to keep the output the same from one run to
		// the next.
		for _, algo := range slices.Sorted(maps.Keys(node.Hashes)) {
			spdxAlgo := sbom.HashAlgorithm(algo).ToSPDX()
			if spdxAlgo == "" {
				// TODO(degradation): the algorithm has no SPDX 2 name.
				continue
			}
			p.PackageChecksums = append(p.PackageChecksums, common.Checksum{
				Algorithm: spdxAlgo,
				Value:     node.Hashes[algo],
			})
		}

		for _, e := range node.ExternalReferences {
			category := s.extRefCategoryFromProtobomExtRef(e)

			if e.Url == "" {
				// TODO(degradation): Handle incomplete external references
				continue
			}
			p.PackageExternalReferences = append(p.PackageExternalReferences, &v2_3.PackageExternalReference{
				Category:           category,
				RefType:            s.extRefTypeFromProtobomExtRef(e),
				Locator:            e.Url,
				ExternalRefComment: e.Comment,
			})
		}

		for _, i := range slices.Sorted(maps.Keys(node.Identifiers)) {
			p.PackageExternalReferences = append(p.PackageExternalReferences, &v2_3.PackageExternalReference{
				Category: sbom.SoftwareIdentifierType(i).ToSPDX2Category(),
				RefType:  sbom.SoftwareIdentifierType(i).ToSPDX2Type(),
				Locator:  node.Identifiers[i],
			})
		}

		// SPDX writes an actor as its name, so a supplier or originator
		// without one cannot be written: tools-golang refuses to encode the
		// empty string, which would fail the whole document.
		if supplier := firstNamedPerson(node.Suppliers); supplier != nil {
			// TODO(degradation): URL, Phone are lost if set
			// TODO(degradation): If is more than one supplier, it will be lost
			p.PackageSupplier = &spdx.Supplier{
				Supplier:     supplier.ToSPDX2ClientString(),
				SupplierType: supplier.ToSPDX2ClientOrg(),
			}
		}

		if originator := firstNamedPerson(node.Originators); originator != nil {
			// TODO(degradation): URL, Phone are lost if set
			// TODO(degradation): If is more than one originator, it will be lost
			p.PackageOriginator = &spdx.Originator{
				Originator:     originator.ToSPDX2ClientString(),
				OriginatorType: originator.ToSPDX2ClientOrg(),
			}
		}

		// Support the properties->annotations mod
		if len(node.Properties) > 0 &&
			serializeopts.IsModEnabled(mod.SPDX_RENDER_PROPERTIES_IN_ANNOTATIONS) {
			for i, property := range node.Properties {
				jsonProperty, err := json.Marshal(property)
				if err != nil {
					return nil, fmt.Errorf(
						"unable to serialize property #%d (%s): %w", i, property.Name, err,
					)
				}
				p.Annotations = append(p.Annotations, spdx.Annotation{
					Annotator: common.Annotator{
						// We fix the annotator version to v1 as we want to identify
						// protobom, yet make the string deterministic:
						Annotator:     "protobom - v1.0.0",
						AnnotatorType: "Tool",
					},
					AnnotationDate: "1970-01-01T00:00:00Z",
					AnnotationType: "OTHER",
					AnnotationSPDXIdentifier: common.DocElementID{
						ElementRefID: common.ElementID(node.Id),
					},
					AnnotationComment: string(jsonProperty),
				})
			}
		}

		// TODO(puerco): Reconcile file in packages
		// The verification code lets a consumer check that the files it has
		// are the files the document describes. It is derived from those
		// files, so it is computed here rather than carried in the protobom.
		if code := packageVerificationCode(bom.NodeList, node); code != "" {
			p.FilesAnalyzed = true
			p.IsFilesAnalyzedTagPresent = true
			p.PackageVerificationCode = &common.PackageVerificationCode{Value: code}
		}

		packages = append(packages, &p)
	}
	return packages, nil
}

// ExtRefCategoryFromProtobomExtRef reads a protobom external reference struct and returns a
// string with the corresponding category
func (s *SPDX23) extRefCategoryFromProtobomExtRef(extref *sbom.ExternalReference) string {
	switch extref.Type {
	case sbom.ExternalReference_BOWER, sbom.ExternalReference_MAVEN_CENTRAL,
		sbom.ExternalReference_NPM, sbom.ExternalReference_NUGET:
		return spdx.CategoryPackageManager
	case sbom.ExternalReference_SECURITY_ADVISORY, sbom.ExternalReference_SECURITY_FIX:
		return spdx.CategorySecurity
	case sbom.ExternalReference_SECURITY_OTHER:
		// This is mapped...
		return spdx.CategorySecurity

	// ... the other security* are data loss hacks
	// TODO(degradation): all the security type could be dumped
	// as security+url but aplications need to opt in
	//
	// if hack then
	// case sbom.ExternalReference_SECURITY_*:
	// return spdx.CategorySecurity
	default:
		return spdxOther
	}
}

// extRefTypeFromProtobomExtRef returns the spdx external reference type
// from a protobom external reference
func (s *SPDX23) extRefTypeFromProtobomExtRef(extref *sbom.ExternalReference) string {
	switch extref.Type {
	case sbom.ExternalReference_BOWER:
		return spdx.PackageManagerBower
	case sbom.ExternalReference_MAVEN_CENTRAL:
		return spdx.PackageManagerMavenCentral
	case sbom.ExternalReference_NPM:
		return spdx.PackageManagerNpm
	case sbom.ExternalReference_NUGET:
		return spdx.PackageManagerNuGet
	case sbom.ExternalReference_OTHER:
		return spdxOther
	case sbom.ExternalReference_SECURITY_ADVISORY:
		return spdx.SecurityAdvisory
	case sbom.ExternalReference_SECURITY_FIX:
		return spdx.SecurityFix
	case sbom.ExternalReference_SECURITY_OTHER:
		return spdx.SecurityUrl
	default:
		return spdxOther
	}
}

// edgeTypeToSPDXRel returns the SPDX analogous type for the protobom edge type
func edgeTypeToSPDXRel(edgeType sbom.Edge_Type) string {
	switch edgeType {
	case sbom.Edge_UNKNOWN:
		return ""
	case sbom.Edge_amends:
		return common.TypeRelationshipAmends
	case sbom.Edge_ancestor:
		return common.TypeRelationshipAncestorOf
	case sbom.Edge_buildDependency:
		return common.TypeRelationshipBuildDependencyOf
	case sbom.Edge_buildTool:
		return common.TypeRelationshipBuildToolOf
	case sbom.Edge_contains:
		return common.TypeRelationshipContains
	case sbom.Edge_contained_by:
		return common.TypeRelationshipContainedBy
	case sbom.Edge_copy:
		return common.TypeRelationshipCopyOf
	case sbom.Edge_dataFile:
		return common.TypeRelationshipDataFileOf
	case sbom.Edge_dependencyManifest:
		return "DEPENDENCY_MANIFEST_OF" // Missing in spdx
	case sbom.Edge_dependsOn:
		return common.TypeRelationshipDependsOn
	case sbom.Edge_dependencyOf:
		return common.TypeRelationshipDependencyOf
	case sbom.Edge_descendant:
		return common.TypeRelationshipDescendantOf
	case sbom.Edge_describes:
		return common.TypeRelationshipDescribe
	case sbom.Edge_describedBy:
		return common.TypeRelationshipDescribeBy
	case sbom.Edge_devDependency:
		return common.TypeRelationshipDevDependencyOf
	case sbom.Edge_devTool:
		return common.TypeRelationshipDevToolOf
	case sbom.Edge_distributionArtifact:
		return common.TypeRelationshipDistributionArtifact
	case sbom.Edge_documentation:
		return common.TypeRelationshipDocumentationOf
	case sbom.Edge_dynamicLink:
		return common.TypeRelationshipDynamicLink
	case sbom.Edge_example:
		return common.TypeRelationshipExampleOf
	case sbom.Edge_expandedFromArchive:
		return common.TypeRelationshipExpandedFromArchive
	case sbom.Edge_fileAdded:
		return common.TypeRelationshipFileAdded
	case sbom.Edge_fileDeleted:
		return common.TypeRelationshipFileDeleted
	case sbom.Edge_fileModified:
		return common.TypeRelationshipFileModified
	case sbom.Edge_generates:
		return common.TypeRelationshipGenerates
	case sbom.Edge_generatedFrom:
		return common.TypeRelationshipGeneratedFrom
	case sbom.Edge_metafile:
		return common.TypeRelationshipMetafileOf
	case sbom.Edge_optionalComponent:
		return common.TypeRelationshipOptionalComponentOf
	case sbom.Edge_optionalDependency:
		return common.TypeRelationshipOptionalDependencyOf
	case sbom.Edge_other:
		return common.TypeRelationshipOther
	case sbom.Edge_packages:
		return common.TypeRelationshipPackageOf
	case sbom.Edge_patch:
		return common.TypeRelationshipPatchApplied
	case sbom.Edge_prerequisite:
		return common.TypeRelationshipHasPrerequisite
	case sbom.Edge_prerequisiteFor:
		return common.TypeRelationshipPrerequisiteFor
	case sbom.Edge_providedDependency:
		return common.TypeRelationshipProvidedDependencyOf
	case sbom.Edge_requirementFor:
		return common.TypeRelationshipRequirementDescriptionFor
	case sbom.Edge_runtimeDependency:
		return common.TypeRelationshipRuntimeDependencyOf
	case sbom.Edge_specificationFor:
		return common.TypeRelationshipSpecificationFor
	case sbom.Edge_staticLink:
		return common.TypeRelationshipStaticLink
	case sbom.Edge_test:
		return common.TypeRelationshipTestOf
	case sbom.Edge_testCase:
		return common.TypeRelationshipTestCaseOf
	case sbom.Edge_testDependency:
		return common.TypeRelationshipTestDependencyOf
	case sbom.Edge_testTool:
		return common.TypeRelationshipTestToolOf
	case sbom.Edge_variant:
		return common.TypeRelationshipVariantOf
	default:
		return ""
	}
}

// firstNamedPerson returns the first of the people that has a name, or nil
// when none has.
func firstNamedPerson(people []*sbom.Person) *sbom.Person {
	for _, p := range people {
		if p.GetName() != "" {
			return p
		}
	}
	return nil
}
