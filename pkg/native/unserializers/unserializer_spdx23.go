package unserializers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	spdxjson "github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/spdx/v2/common"
	spdx23 "github.com/spdx/tools-golang/spdx/v2/v2_3"
	"google.golang.org/protobuf/types/known/timestamppb"

	protospdx "github.com/protobom/protobom/pkg/formats/spdx"
	"github.com/protobom/protobom/pkg/mod"
	"github.com/protobom/protobom/pkg/native"
	"github.com/protobom/protobom/pkg/sbom"
)

var _ native.Unserializer = &SPDX23{}

// protobomAnnotator is the fixed annotator string protobom writes when storing
// properties as SPDX annotations. See [mod.SPDX_READ_ANNOTATIONS_TO_PROPERTIES].
const protobomAnnotator = "protobom - v1.0.0"

type SPDX23 struct{}

func NewSPDX23() *SPDX23 {
	return &SPDX23{}
}

// buildDocumentIdentifier builds the protobom identifier from
// the SPDX information.
func buildDocumentIdentifier(doc *spdx23.Document) string {
	// The namespace isentifies the spdx document uniquely
	if doc.DocumentNamespace != "" {
		return fmt.Sprintf("%s#%s", doc.DocumentNamespace, doc.SPDXIdentifier)
	}

	// If we don't have a namespace it is an invalid SPDX doc, but
	// protobom needs one so let's generate an URI
	return fmt.Sprintf(
		"%s/protobom-%s#%s", "https://spdx.org/spdxdocs",
		uuid.NewString(), doc.SPDXIdentifier,
	)
}

// ParseStream reads an io.Reader to parse an SPDX 2.3 document from it
func (u *SPDX23) Unserialize(r io.Reader, opts *native.UnserializeOptions, _ interface{}) (*sbom.Document, error) {
	spdxDoc, err := spdxjson.Read(r)
	if err != nil {
		return nil, fmt.Errorf("parsing SPDX json: %w", err)
	}

	return u.unserializeDocument(spdxDoc, opts)
}

// unserializeDocument converts an SPDX 2.3 document parsed by
// spdx/tools-golang into its protobom representation. It is shared by
// the encoding-specific unserializers (JSON and tag-value).
func (u *SPDX23) unserializeDocument(spdxDoc *spdx23.Document, opts *native.UnserializeOptions) (*sbom.Document, error) {
	bom := sbom.NewDocument()
	bom.Metadata.Id = buildDocumentIdentifier(spdxDoc)
	bom.Metadata.Name = spdxDoc.DocumentName
	bom.Metadata.Comment = spdxDoc.DocumentComment

	// TODO(degradation): External document references

	// TODO(puerco) Top level elements
	if spdxDoc.CreationInfo != nil {
		if t := u.spdxDateToTime(spdxDoc.CreationInfo.Created); t != nil {
			bom.Metadata.Date = timestamppb.New(*t)
		}
		if spdxDoc.CreationInfo.Creators != nil {
			for _, c := range spdxDoc.CreationInfo.Creators {
				// TODO: We need to create a parser library in formats/spdx
				if c.CreatorType == protospdx.Tool {
					// SPDX 2 states a tool as "name-version".
					name, version := splitToolName(c.Creator)
					bom.Metadata.Tools = append(bom.Metadata.Tools, &sbom.Tool{Name: name, Version: version})
					continue
				}
				// SPDX 2 states an author as "name (email)".
				name, email := protospdx.SplitActor(c.Creator)
				bom.Metadata.Authors = append(bom.Metadata.Authors, &sbom.Person{
					Name:  name,
					Email: email,
					IsOrg: c.CreatorType == protospdx.Organization,
				})
			}
		}
	}

	// TODO(degradation): SPDX LicenseVersion

	for _, p := range spdxDoc.Packages {
		bom.NodeList.AddNode(u.packageToNode(opts, p))
	}

	for _, f := range spdxDoc.Files {
		bom.NodeList.AddNode(u.fileToNode(f))
	}

	for _, r := range spdxDoc.Relationships {
		// A relationship ending in NOASSERTION or NONE says the document
		// declines to name, or has no, related element: there is no node
		// for an edge to reach, so it is not read.
		if r.RefA.SpecialID != "" || r.RefB.SpecialID != "" {
			continue
		}
		// The SPDX go library surfaces the JSON top-level elements as relationships:
		if r.RefA.ElementRefID == protospdx.DOCUMENT && strings.EqualFold(r.Relationship, "DESCRIBES") {
			bom.NodeList.RootElements = append(bom.NodeList.RootElements, string(r.RefB.ElementRefID))
		} else if r.RefB.ElementRefID == protospdx.DOCUMENT && strings.EqualFold(r.Relationship, "DESCRIBED_BY") {
			bom.NodeList.RootElements = append(bom.NodeList.RootElements, string(r.RefA.ElementRefID))
		} else {
			bom.NodeList.AddEdge(u.relationshipToEdge(r))
		}
	}

	return bom, nil
}

// spdx2URL returns the URL stated in an SPDX 2 location field. The NOASSERTION
// and NONE values the specification allows in place of a URL are not data
// and are read as an empty URL. The serializer restores NOASSERTION where the
// specification requires a value.
func spdx2URL(value string) string {
	if value == protospdx.NOASSERTION || value == protospdx.NONE {
		return ""
	}
	return value
}

// packageToNode assigns the data from an SPDX package into a new Node
func (u *SPDX23) packageToNode(opts *native.UnserializeOptions, p *spdx23.Package) *sbom.Node {
	n := &sbom.Node{
		Id:              string(p.PackageSPDXIdentifier),
		Type:            sbom.Node_PACKAGE,
		Name:            p.PackageName,
		Version:         p.PackageVersion,
		FileName:        p.PackageFileName,
		UrlHome:         spdx2URL(p.PackageHomePage),
		UrlDownload:     spdx2URL(p.PackageDownloadLocation),
		LicenseComments: p.PackageLicenseComments,
		Copyright:       p.PackageCopyrightText,
		SourceInfo:      p.PackageSourceInfo,
		Comment:         p.PackageComment,
		Summary:         p.PackageSummary,
		Description:     p.PackageDescription,
		Attribution:     p.PackageAttributionTexts,
		Identifiers:     map[int32]string{},
	}

	// SPDX 2.3 PrimaryPackagePurpose types: APPLICATION | FRAMEWORK | LIBRARY | CONTAINER | OPERATING-SYSTEM | DEVICE | FIRMWARE | SOURCE | ARCHIVE | FILE | INSTALL | OTHER
	switch p.PrimaryPackagePurpose {
	case "APPLICATION":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_APPLICATION}
	case "FRAMEWORK":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_FRAMEWORK}
	case "LIBRARY":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_LIBRARY}
	case "CONTAINER":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_CONTAINER}
	case "OPERATING-SYSTEM":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_OPERATING_SYSTEM}
	case "DEVICE":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_DEVICE}
	case "FIRMWARE":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_FIRMWARE}
	case "SOURCE":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_SOURCE}
	case "ARCHIVE":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_ARCHIVE}
	case "FILE":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_FILE}
	case "INSTALL":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_INSTALL}
	case "OTHER":
		n.PrimaryPurpose = []sbom.Purpose{sbom.Purpose_OTHER}
	case "":
	default:
		// TODO(degradation): unknown PrimaryPackagePurpose not preserved in protobom struct
	}

	// TODO(degradation) NOASSERTION
	if p.PackageLicenseConcluded != protospdx.NOASSERTION && p.PackageLicenseConcluded != "" {
		n.LicenseConcluded = p.PackageLicenseConcluded
	}

	// TODO(degradation) NOASSERTION
	if p.PackageLicenseDeclared != protospdx.NOASSERTION && p.PackageLicenseDeclared != "" {
		n.Licenses = []string{p.PackageLicenseDeclared}
	}

	if len(p.PackageChecksums) > 0 {
		n.Hashes = map[int32]string{}
		for _, h := range p.PackageChecksums {
			algo := sbom.HashAlgorithmFromSPDX(h.Algorithm)
			if algo == sbom.HashAlgorithm_UNKNOWN {
				// TODO(degradation): Invalid algorithm in SBOM
				continue
			}
			n.Hashes[int32(algo)] = h.Value
		}
	}

	if len(p.PackageExternalReferences) > 0 {
		n.ExternalReferences = []*sbom.ExternalReference{}
		for _, r := range p.PackageExternalReferences {
			extRefType, isIdentifier, err := u.extRefToProtobomEnum(r)
			if err != nil {
				// TODO(degradation): Invalid external reference
				continue
			}

			if !isIdentifier {
				// Else, it goes into the external references
				n.ExternalReferences = append(n.ExternalReferences, &sbom.ExternalReference{
					Url:     r.Locator,
					Type:    extRefType,
					Comment: r.ExternalRefComment,
				})
				continue
			}

			// If it is a software identifier, catch it and continue:
			idType := u.extRefTypeToIdentifierType(r.RefType)
			if idType != sbom.SoftwareIdentifierType_UNKNOWN_IDENTIFIER_TYPE {
				n.Identifiers[int32(idType)] = r.Locator
				continue
			}
		}
	}

	if t := u.spdxDateToTime(p.ValidUntilDate); t != nil {
		n.ValidUntilDate = timestamppb.New(*t)
	}
	if t := u.spdxDateToTime(p.ReleaseDate); t != nil {
		n.ReleaseDate = timestamppb.New(*t)
	}
	if t := u.spdxDateToTime(p.BuiltDate); t != nil {
		n.BuildDate = timestamppb.New(*t)
	}

	// The SPDX library hands the supplier and originator over as the
	// "name (email)" string SPDX 2 states them with, so the email is split
	// off here.
	if p.PackageSupplier != nil && p.PackageSupplier.Supplier != protospdx.NOASSERTION && p.PackageSupplier.Supplier != "" {
		name, email := protospdx.SplitActor(p.PackageSupplier.Supplier)
		n.Suppliers = []*sbom.Person{{
			Name:  name,
			Email: email,
			IsOrg: p.PackageSupplier.SupplierType == protospdx.Organization,
		}}
	}

	if p.PackageOriginator != nil && p.PackageOriginator.Originator != protospdx.NOASSERTION && p.PackageOriginator.Originator != "" {
		name, email := protospdx.SplitActor(p.PackageOriginator.Originator)
		n.Originators = []*sbom.Person{{
			Name:  name,
			Email: email,
			IsOrg: p.PackageOriginator.OriginatorType == protospdx.Organization,
		}}
	}

	// If the hack to read properties is enabled, unmarshall any properties
	// created by protobom:
	if opts.IsModEnabled(mod.SPDX_READ_ANNOTATIONS_TO_PROPERTIES) {
		for i := range p.Annotations {
			if p.Annotations[i].Annotator.AnnotatorType != protospdx.Tool ||
				p.Annotations[i].Annotator.Annotator != protobomAnnotator {
				continue
			}

			property := &sbom.Property{}
			if err := json.Unmarshal([]byte(p.Annotations[i].AnnotationComment), property); err != nil {
				continue
			}
			n.Properties = append(n.Properties, property)
		}
	}

	return n
}

// spdxDateToTime is a utility function that turns a date into a go time.Time
func (*SPDX23) spdxDateToTime(date string) *time.Time {
	if date == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, date)
	if err != nil {
		logrus.Warnf("invalid time format in %s", date)
		return nil
	}
	return &t
}

// fileToNode converts a file from SPDX into a protobom node
func (u *SPDX23) fileToNode(f *spdx23.File) *sbom.Node {
	n := &sbom.Node{
		Id:              string(f.FileSPDXIdentifier),
		Type:            sbom.Node_FILE,
		Name:            f.FileName,
		LicenseComments: f.LicenseComments,
		Copyright:       f.FileCopyrightText,
		Comment:         f.FileComment,
		Attribution:     append([]string{}, f.FileAttributionTexts...),
		Suppliers:       []*sbom.Person{},
		Originators:     []*sbom.Person{},
		FileTypes:       f.FileTypes,
	}

	// Filter LicenseInfoInFiles, skip "NOASSERTION"
	if len(f.LicenseInfoInFiles) > 0 {
		filtered := make([]string, 0, len(f.LicenseInfoInFiles))
		for _, lic := range f.LicenseInfoInFiles {
			if lic != protospdx.NOASSERTION {
				filtered = append(filtered, lic)
			}
		}
		if len(filtered) > 0 {
			n.Licenses = filtered
		}
	}

	if f.LicenseConcluded != protospdx.NOASSERTION && f.LicenseConcluded != "" {
		n.LicenseConcluded = f.LicenseConcluded
	}

	if len(f.Checksums) > 0 {
		n.Hashes = map[int32]string{}
		for _, h := range f.Checksums {
			algo := sbom.HashAlgorithmFromSPDX(h.Algorithm)
			if algo == sbom.HashAlgorithm_UNKNOWN {
				// TODO(degradation): Invalid SPDX algorith in SBOM. Error? Warning?
				continue
			}
			n.Hashes[int32(algo)] = h.Value
		}
	}

	return n
}

// relationshipToEdge converts the SPDX relationship to a protobom Edge
func (*SPDX23) relationshipToEdge(r *spdx23.Relationship) *sbom.Edge {
	// TODO(degradation) How to handle external documents?
	// TODO(degradation) How to handle NOASSERTION and NONE targets
	e := &sbom.Edge{
		Type: spdxRelToEdgeType(r.Relationship),
		From: string(r.RefA.ElementRefID),
		To:   []string{string(r.RefB.ElementRefID)},
	}
	return e
}

// extRefToProtobomEnum converts the SPDX external reference to the corresponding
// enumerated type. If the type is a software identifier, the function will return
// -1 and the isIdentifier will be set to true.
func (*SPDX23) extRefToProtobomEnum(extref *spdx.PackageExternalReference) (sbom.ExternalReference_ExternalReferenceType, bool, error) {
	switch extref.Category {
	case spdx.CategoryPackageManager:
		switch extref.RefType {
		case spdx.PackageManagerBower:
			return sbom.ExternalReference_BOWER, false, nil
		case spdx.PackageManagerMavenCentral:
			return sbom.ExternalReference_MAVEN_CENTRAL, false, nil
		case spdx.PackageManagerNpm:
			return sbom.ExternalReference_NPM, false, nil
		case spdx.PackageManagerNuGet:
			return sbom.ExternalReference_NUGET, false, nil
		case spdx.PackageManagerPURL:
			// Software identifiers will be captured and set into the software id field
			return -1, true, nil
		default:
			return -1, false, errors.New("invalid package manager type")
		}
	case spdx.CategorySecurity:
		switch extref.RefType {
		case spdx.SecurityAdvisory:
			return sbom.ExternalReference_SECURITY_ADVISORY, false, nil
		case spdx.SecurityFix:
			return sbom.ExternalReference_SECURITY_FIX, false, nil
		case spdx.SecuritySwid:
			return sbom.ExternalReference_SECURITY_SWID, false, nil
		case spdx.SecurityUrl:
			return sbom.ExternalReference_SECURITY_OTHER, false, nil
		case spdx.SecurityCPE22Type, spdx.SecurityCPE23Type:
			// Software identifiers will be captured and set into the software id field
			return -1, true, nil
		default:
			return -1, false, errors.New("invalid security type")
		}
	case spdx.CategoryPersistentId:
		// Persistent IDs are software IDs so we don't read them into
		// external references but still we check they are valid
		switch extref.RefType {
		case spdx.TypePersistentIdGitoid, spdx.TypePersistentIdSwh:
			return -1, true, nil
		default:
			return -1, false, errors.New("invalid persistent id")
		}
	default:
		return sbom.ExternalReference_OTHER, false, nil
	}
}

// extRefTypeToIdentifierType converts an SPDX software identifier type
// to the corresponding type
func (*SPDX23) extRefTypeToIdentifierType(spdxType string) sbom.SoftwareIdentifierType {
	switch spdxType {
	case spdx.PackageManagerPURL:
		return sbom.SoftwareIdentifierType_PURL
	case spdx.SecurityCPE22Type:
		return sbom.SoftwareIdentifierType_CPE22
	case spdx.SecurityCPE23Type:
		return sbom.SoftwareIdentifierType_CPE23
	case spdx.TypePersistentIdGitoid:
		return sbom.SoftwareIdentifierType_GITOID
	case spdx.TypePersistentIdSwh:
		return sbom.SoftwareIdentifierType_SWHID
	default:
		return sbom.SoftwareIdentifierType_UNKNOWN_IDENTIFIER_TYPE
	}
}

// spdxRelToEdgeType returns the protobom edge type for the SPDX relationship type
func spdxRelToEdgeType(spdxRel string) sbom.Edge_Type {
	switch spdxRel {
	case "":
		return sbom.Edge_UNKNOWN
	case common.TypeRelationshipAmends:
		return sbom.Edge_amends
	case common.TypeRelationshipAncestorOf:
		return sbom.Edge_ancestor
	case common.TypeRelationshipBuildDependencyOf:
		return sbom.Edge_buildDependency
	case common.TypeRelationshipBuildToolOf:
		return sbom.Edge_buildTool
	case common.TypeRelationshipContains:
		return sbom.Edge_contains
	case common.TypeRelationshipContainedBy:
		return sbom.Edge_contained_by
	case common.TypeRelationshipCopyOf:
		return sbom.Edge_copy
	case common.TypeRelationshipDataFileOf:
		return sbom.Edge_dataFile
	case "DEPENDENCY_MANIFEST_OF":
		return sbom.Edge_dependencyManifest
	case common.TypeRelationshipDependsOn:
		return sbom.Edge_dependsOn
	case common.TypeRelationshipDependencyOf:
		return sbom.Edge_dependencyOf
	case common.TypeRelationshipDescendantOf:
		return sbom.Edge_descendant
	case common.TypeRelationshipDescribe:
		return sbom.Edge_describes
	case common.TypeRelationshipDescribeBy:
		return sbom.Edge_describedBy
	case common.TypeRelationshipDevDependencyOf:
		return sbom.Edge_devDependency
	case common.TypeRelationshipDevToolOf:
		return sbom.Edge_devTool
	case common.TypeRelationshipDistributionArtifact:
		return sbom.Edge_distributionArtifact
	case common.TypeRelationshipDocumentationOf:
		return sbom.Edge_documentation
	case common.TypeRelationshipDynamicLink:
		return sbom.Edge_dynamicLink
	case common.TypeRelationshipExampleOf:
		return sbom.Edge_example
	case common.TypeRelationshipExpandedFromArchive:
		return sbom.Edge_expandedFromArchive
	case common.TypeRelationshipFileAdded:
		return sbom.Edge_fileAdded
	case common.TypeRelationshipFileDeleted:
		return sbom.Edge_fileDeleted
	case common.TypeRelationshipFileModified:
		return sbom.Edge_fileModified
	case common.TypeRelationshipGenerates:
		return sbom.Edge_generates
	case common.TypeRelationshipGeneratedFrom:
		return sbom.Edge_generatedFrom
	case common.TypeRelationshipMetafileOf:
		return sbom.Edge_metafile
	case common.TypeRelationshipOptionalComponentOf:
		return sbom.Edge_optionalComponent
	case common.TypeRelationshipOptionalDependencyOf:
		return sbom.Edge_optionalDependency
	case common.TypeRelationshipOther:
		return sbom.Edge_other
	case common.TypeRelationshipPackageOf:
		return sbom.Edge_packages
	case common.TypeRelationshipPatchApplied:
		return sbom.Edge_patch
	case common.TypeRelationshipHasPrerequisite:
		return sbom.Edge_prerequisite
	case common.TypeRelationshipPrerequisiteFor:
		return sbom.Edge_prerequisiteFor
	case common.TypeRelationshipProvidedDependencyOf:
		return sbom.Edge_providedDependency
	case common.TypeRelationshipRequirementDescriptionFor:
		return sbom.Edge_requirementFor
	case common.TypeRelationshipRuntimeDependencyOf:
		return sbom.Edge_runtimeDependency
	case common.TypeRelationshipSpecificationFor:
		return sbom.Edge_specificationFor
	case common.TypeRelationshipStaticLink:
		return sbom.Edge_staticLink
	case common.TypeRelationshipTestOf:
		return sbom.Edge_test
	case common.TypeRelationshipTestCaseOf:
		return sbom.Edge_testCase
	case common.TypeRelationshipTestDependencyOf:
		return sbom.Edge_testDependency
	case common.TypeRelationshipTestToolOf:
		return sbom.Edge_testTool
	case common.TypeRelationshipVariantOf:
		return sbom.Edge_variant
	default:
		return sbom.Edge_UNKNOWN
	}
}
