package unserializers

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"

	cdxformats "github.com/protobom/protobom/pkg/formats/cyclonedx"
	"github.com/protobom/protobom/pkg/licenselist"
	"github.com/protobom/protobom/pkg/native"
	"github.com/protobom/protobom/pkg/sbom"
)

var _ native.Unserializer = &CDX{}

type CDX struct {
	version  string
	encoding string
}

func NewCDX(version, encoding string) *CDX {
	return &CDX{
		version:  version,
		encoding: encoding,
	}
}

// Unserialize reads datq data from io.Reader r and parses it as a CycloneDX
// document. If successful returns a protobom Document loaded with the SBOM data.
func (u *CDX) Unserialize(r io.Reader, _ *native.UnserializeOptions, _ interface{}) (*sbom.Document, error) {
	bom := new(cdx.BOM)

	encoding, err := cdxformats.ParseEncoding(u.encoding)
	if err != nil {
		return nil, err
	}
	decoder := cdx.NewBOMDecoder(r, encoding)
	if err := decoder.Decode(bom); err != nil {
		return nil, fmt.Errorf("decoding cyclonedx: %w", err)
	}

	// A document that states no version has version 1, the CycloneDX
	// default, which the decoder leaves as zero.
	version := bom.Version
	if version < 1 {
		version = 1
	}

	md := &sbom.Metadata{
		Id:      bom.SerialNumber,
		Version: fmt.Sprintf("%d", version),
		Date:    &timestamppb.Timestamp{},
		Tools:   []*sbom.Tool{},
		Authors: []*sbom.Person{},
	}

	doc := &sbom.Document{
		Metadata: md,
		NodeList: &sbom.NodeList{},
	}

	// Occurrences of each content checksum among the components read so far
	// that have no bom-ref, to tell identical ones apart (see componentToNode).
	autoIDs := map[string]int{}

	if bom.Metadata != nil {
		if bom.Metadata.Lifecycles != nil {
			for _, lc := range *bom.Metadata.Lifecycles {
				name := lc.Name
				desc := lc.Description
				t := u.phaseToSBOMType(&lc.Phase)
				if name == "" {
					name = string(lc.Phase)
				}
				// A lifecycle without a phase is a named entry. The serializer
				// writes the protobom types that have no CycloneDX phase this
				// way, so read those names back into the equivalent type.
				if lc.Phase == "" {
					t = namedLifecycleToSBOMType(lc.Name)
				}

				md.DocumentTypes = append(md.DocumentTypes, &sbom.DocumentType{
					Name:        &name,
					Description: &desc,
					Type:        t,
				})
			}
		}
		if bom.Metadata.Component != nil {
			nl, err := u.componentToNodeList(bom.Metadata.Component, autoIDs)
			if err != nil {
				return nil, fmt.Errorf("converting main bom component to node: %w", err)
			}
			if len(nl.RootElements) > 1 {
				logrus.Warnf("root nodelist has %d components, this should not happen", len(nl.RootElements))
			}
			doc.NodeList.Add(nl)
		}
		if bom.Metadata.Timestamp != "" {
			t, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp)
			if err != nil {
				logrus.Warnf("unable to parse time %q: %v", bom.Metadata.Timestamp, err)
			} else {
				md.Date = timestamppb.New(t)
			}
		}
		// The manufacturer is the organization that created the BOM: an
		// author as much as the people listed and ahead of them, the one an SPDX
		// document names as an organization in its creators.
		if manufacturer := u.entityToPerson(bom.Metadata.Manufacturer); manufacturer != nil {
			md.Authors = append(md.Authors, manufacturer)
		}
		if bom.Metadata.Authors != nil {
			for _, author := range *bom.Metadata.Authors {
				md.Authors = append(md.Authors, &sbom.Person{
					Name:  author.Name,
					Email: author.Email,
					Phone: author.Phone,
				})
			}
		}
		if bom.Metadata.Tools != nil && bom.Metadata.Tools.Tools != nil {
			// Only the legacy tools array maps onto protobom's flat Tool.
			// A tool expressed as a component carries full component data
			// and possibly a dependency tree that a flat Tool cannot hold,
			// so those are left unread until protobom can model them as
			// part of the graph (see docs/tool-representation.md), and
			// services are out of protobom's scope.
			// TODO(degradation): tool components and services are dropped.
			for _, tool := range *bom.Metadata.Tools.Tools {
				md.Tools = append(md.Tools, &sbom.Tool{
					Name:    tool.Name,
					Version: tool.Version,
					Vendor:  tool.Vendor,
				})
			}
		}
	}

	// Cycle all components and get their graph fragments. A CycloneDX BOM
	// without a metadata.component is treated as "headless": each top-level
	// component becomes a protobom root node. This matches the inverse of
	// the mod.CYCLONEDX_MULTIROOT_HEADLESS write path.
	hasRootComponent := bom.Metadata != nil && bom.Metadata.Component != nil
	if bom.Components != nil {
		// Scope relationships of the top level components to the document
		// root node, collected while cycling the components:
		scopeEdges := []*sbom.Edge{}
		// Accumulate every component fragment into a single NodeList, then
		// merge it into the document once. Merging per component made parsing
		// O(components^2): both Add and RelateNodeListAtID rebuild a full
		// node/edge index of the (ever-growing) document on every call, so a
		// doc with N components re-indexed the whole graph N times. Batching
		// the merge indexes once, making this O(nodes+edges).
		combined := &sbom.NodeList{}
		seen := make(map[string]struct{})
		for i := range *bom.Components {
			component := &(*bom.Components)[i]
			nl, err := u.componentToNodeList(component, autoIDs)
			if err != nil {
				return nil, fmt.Errorf("converting component to node: %w", err)
			}
			for _, n := range nl.Nodes {
				if _, ok := seen[n.GetId()]; ok {
					continue
				}
				seen[n.GetId()] = struct{}{}
				combined.Nodes = append(combined.Nodes, n)
			}
			combined.Edges = append(combined.Edges, nl.Edges...)
			combined.RootElements = append(combined.RootElements, nl.RootElements...)

			// The component scope describes how it relates to the node it
			// descends from, here the document root. We capture it as an
			// edge of the equivalent relationship type.
			if et, ok := u.scopeToEdgeType(component.Scope); ok {
				if hasRootComponent {
					scopeEdges = append(scopeEdges, &sbom.Edge{
						Type: et,
						From: nl.RootElements[0],
						To:   []string{doc.NodeList.RootElements[0]},
					})
				}
				// TODO(degradation): In a headless document the top level
				// components have no parent node to relate to, so their
				// scope is lost.
			}
		}

		// If the CDX doc does not have a top level component,
		// then the nodes come in as top level nodes:
		if !hasRootComponent {
			doc.NodeList.Add(combined)

			// ... unless we have a top level component. Then we descend
			// all body nodes from it:
		} else {
			if err := doc.NodeList.RelateNodeListAtID(combined, doc.NodeList.RootElements[0], sbom.Edge_contains); err != nil {
				return nil, fmt.Errorf("relating components to root node: %w", err)
			}
			doc.NodeList.MergeEdges(scopeEdges)
		}
	}

	// Parse the dependency graph
	deps := u.parseDependencyGraph(bom)

	// Now append the dependency data to the document nodelist
	doc.NodeList.MergeEdges(deps)

	return doc, nil
}

// componentToNodes takes a CycloneDX component and computes its graph fragment,
// returning a nodelist
func (u *CDX) componentToNodeList(component *cdx.Component, autoIDs map[string]int) (*sbom.NodeList, error) {
	node, err := u.componentToNode(component, autoIDs)
	if err != nil {
		return nil, fmt.Errorf("converting cdx component to node: %w", err)
	}

	nl := &sbom.NodeList{
		Nodes:        []*sbom.Node{node},
		Edges:        []*sbom.Edge{},
		RootElements: []string{node.Id},
	}

	if component.Components != nil {
		for i := range *component.Components {
			subComponent := &(*component.Components)[i]
			subList, err := u.componentToNodeList(subComponent, autoIDs)
			if err != nil {
				return nil, fmt.Errorf("converting subcomponent to nodelist: %w", err)
			}
			subRoot := subList.RootElements[0]
			if err := nl.RelateNodeListAtID(subList, node.Id, sbom.Edge_contains); err != nil {
				return nil, fmt.Errorf("relating subcomponents to new node: %w", err)
			}

			// The subcomponent scope describes how it relates to the
			// component containing it. We capture it as an edge of the
			// equivalent relationship type.
			if et, ok := u.scopeToEdgeType(subComponent.Scope); ok {
				nl.Edges = append(nl.Edges, &sbom.Edge{
					Type: et,
					From: subRoot,
					To:   []string{node.Id},
				})
			}
		}
	}

	return nl, nil
}

// scopeToEdgeType returns the protobom edge type equivalent to a CycloneDX
// component scope. Scope is structural data: it describes how the component
// relates to the node it descends from, so protobom abstracts it into the
// graph as a relationship from the scoped component to its parent. The
// resulting edge types reserialize to the equivalent SPDX relationships
// (OPTIONAL_COMPONENT_OF, DEV_DEPENDENCY_OF, RUNTIME_DEPENDENCY_OF).
//
// The second return value is false when the scope does not translate to an
// edge: an absent scope produces no relationship to preserve round-trip
// fidelity, even though CycloneDX semantics default it to "required".
func (u *CDX) scopeToEdgeType(scope cdx.Scope) (sbom.Edge_Type, bool) {
	switch scope {
	case cdx.ScopeRequired:
		return sbom.Edge_runtimeDependency, true
	case cdx.ScopeOptional:
		return sbom.Edge_optionalComponent, true
	case cdx.ScopeExcluded:
		return sbom.Edge_devDependency, true
	default:
		// TODO(degradation): An unknown scope value is dropped.
		return sbom.Edge_UNKNOWN, false
	}
}

func (u *CDX) componentToNode(c *cdx.Component, autoIDs map[string]int) (*sbom.Node, error) { //nolint:unparam
	node := &sbom.Node{
		Id:                 c.BOMRef,
		Type:               sbom.Node_PACKAGE,
		Name:               c.Name,
		Version:            c.Version,
		Licenses:           u.licenseChoicesToLicenseList(c.Licenses),
		LicenseConcluded:   u.licenseChoicesToLicenseString(c.Licenses),
		Copyright:          c.Copyright,
		ContentType:        c.MIMEType,
		Hashes:             map[int32]string{},
		Description:        c.Description,
		Attribution:        []string{},
		Suppliers:          []*sbom.Person{},
		Originators:        []*sbom.Person{},
		ExternalReferences: []*sbom.ExternalReference{},
		Identifiers:        map[int32]string{},
		FileTypes:          []string{},
	}

	// The CycloneDX supplier is an organizational entity, so the person
	// read back is always marked as an organization.
	if supplier := u.entityToPerson(c.Supplier); supplier != nil {
		node.Suppliers = []*sbom.Person{supplier}
	}

	// The manufacturer is the organization that created the component,
	// what SPDX calls its originator. It goes first, ahead of the people
	// the component lists as authors.
	if manufacturer := u.entityToPerson(c.Manufacturer); manufacturer != nil {
		node.Originators = append(node.Originators, manufacturer)
	}

	node.PrimaryPurpose = []sbom.Purpose{u.componentTypeToPurpose(c.Type)}

	// Protobom recognizes files in CycloneDX SBOMs when a component is of
	// type file. In that case we flip the type bit:
	if u.componentTypeToPurpose(c.Type) == sbom.Purpose_FILE {
		node.Type = sbom.Node_FILE
	}

	node.ExternalReferences = u.unserializeExternalReferences(c.ExternalReferences)

	// The first website and distribution references are the component's
	// home and download URLs. The reference itself is only kept when it
	// carries data beyond the URL, which the node fields cannot hold.
	node.UrlHome, node.ExternalReferences = extractURLReference(node.ExternalReferences, sbom.ExternalReference_WEBSITE)
	node.UrlDownload, node.ExternalReferences = extractURLReference(node.ExternalReferences, sbom.ExternalReference_DOWNLOAD)

	// Named external references:
	if c.CPE != "" {
		t := sbom.SoftwareIdentifierType_CPE22
		if strings.HasPrefix(c.CPE, "cpe:2.3") {
			t = sbom.SoftwareIdentifierType_CPE23
		}
		node.Identifiers[int32(t)] = c.CPE
	}

	if c.PackageURL != "" {
		node.Identifiers[int32(sbom.SoftwareIdentifierType_PURL)] = c.PackageURL
	}

	if c.OmniborID != nil && len(*c.OmniborID) > 0 {
		// OmniBOR identifiers are gitoids.
		// TODO(degradation): protobom holds one gitoid per node, any
		// additional OmniBOR identifiers are dropped.
		node.Identifiers[int32(sbom.SoftwareIdentifierType_GITOID)] = (*c.OmniborID)[0]
	}

	if c.SWHID != nil && len(*c.SWHID) > 0 {
		// TODO(degradation): protobom holds one SWHID per node, any
		// additional ones are dropped.
		node.Identifiers[int32(sbom.SoftwareIdentifierType_SWHID)] = (*c.SWHID)[0]
	}

	if c.Authors != nil {
		for _, author := range *c.Authors {
			node.Originators = append(node.Originators, &sbom.Person{
				Name:  author.Name,
				Email: author.Email,
				Phone: author.Phone,
			})
		}
	}

	// CycloneDX 1.2 to 1.5 state the author of a component as a string, which
	// 1.6 deprecated for the authors list. It is the same originator, unless
	// the list already states it.
	if author := strings.TrimSpace(c.Author); author != "" {
		name, email := cdxformats.ParseAuthor(author)
		if !slices.ContainsFunc(node.Originators, func(p *sbom.Person) bool {
			return p.Name == name && p.Email == email
		}) {
			node.Originators = append(node.Originators, &sbom.Person{
				Name:  name,
				Email: email,
			})
		}
	}

	if c.Hashes != nil {
		for _, h := range *c.Hashes {
			algo := sbom.HashAlgorithmFromCDX(h.Algorithm)
			if algo == sbom.HashAlgorithm_UNKNOWN {
				// TODO(degradation): Well, not deprecation but invalid SBOM
				continue
			}

			if _, ok := node.Hashes[int32(algo)]; ok {
				// TODO(degradation): Data loss from two hashes of the same algorithm
				continue
			}
			node.Hashes[int32(algo)] = h.Value
		}
	}

	if c.Properties != nil && len(*c.Properties) > 0 {
		ps := make([]*sbom.Property, 0, len(*c.Properties))
		for _, p := range *c.Properties {
			protoprop := sbom.NewProperty()
			protoprop.Name = p.Name
			protoprop.Data = p.Value
			ps = append(ps, protoprop)
		}
		node.Properties = ps
	}

	// Generate a new ID if none is set. The identifier is derived from the
	// node's content so it does not depend on where the component sits in
	// the document and survives reserialization. Identical components are
	// told apart by their occurrence number in read order.
	if node.Id == "" {
		sum := node.Checksum()[:16]
		autoIDs[sum]++
		if n := autoIDs[sum]; n > 1 {
			sum = fmt.Sprintf("%s-%d", sum, n)
		}
		node.Id = sbom.NewNodeIdentifier(sbom.NodeIdentifierPrefixAuto, sum)
	}

	return node, nil
}

// parseDependencyGraph parses the bom dependency graph and returns the
// protobom Edge set with the data.
func (u *CDX) parseDependencyGraph(bom *cdx.BOM) []*sbom.Edge {
	ret := []*sbom.Edge{}
	mapa := map[string]*sbom.Edge{}

	// Avoid panicking if no deps are set:
	if bom.Dependencies == nil {
		return ret
	}

	for _, d := range *bom.Dependencies {
		if _, ok := mapa[d.Ref]; !ok {
			mapa[d.Ref] = sbom.NewEdge()
			mapa[d.Ref].From = d.Ref
			mapa[d.Ref].Type = sbom.Edge_dependsOn
		}

		// d.Dependencies is a pointer, so we can panic if nil,
		if d.Dependencies == nil {
			continue
		}

		mapa[d.Ref].To = append(mapa[d.Ref].To, *d.Dependencies...)
	}

	for _, e := range mapa {
		ret = append(ret, e)
	}

	return ret
}

// unserializeExternalReferences reads a slice of cyclonedx references and returns
// tjeir protobom equivalents.
func (u *CDX) unserializeExternalReferences(cdxReferences *[]cdx.ExternalReference) []*sbom.ExternalReference {
	ret := []*sbom.ExternalReference{}
	// If there are no ext references. Done.
	if cdxReferences == nil {
		return ret
	}

	for _, extRef := range *cdxReferences {
		nref := &sbom.ExternalReference{
			Url:     extRef.URL,
			Comment: extRef.Comment,
			Hashes:  map[int32]string{},
			Type:    u.cdxExtRefTypeToProtobomType(extRef.Type),
		}
		if extRef.Hashes != nil {
			for _, h := range *extRef.Hashes {
				algo := int32(u.cdxHashAlgoToProtobomAlgo(h.Algorithm))
				// TODO(degradation): Data loss happens if algorithm is repeated
				// TODO(degradation): Data loss most likely when reading unknown algorithms
				nref.Hashes[algo] = h.Value
			}
		}
		ret = append(ret, nref)
	}
	return ret
}

// extractURLReference returns the URL of the first external reference of
// type t and the reference list without it. The reference stays in the list
// when it has a comment or hashes, as those would otherwise be lost.
func extractURLReference(
	refs []*sbom.ExternalReference, t sbom.ExternalReference_ExternalReferenceType,
) (string, []*sbom.ExternalReference) {
	for i, er := range refs {
		if er.Type != t || er.Url == "" {
			continue
		}
		if er.Comment == "" && len(er.Hashes) == 0 {
			refs = slices.Delete(refs, i, i+1)
		}
		return er.Url, refs
	}
	return "", refs
}

// isConcludedLicense returns true when a license choice carries the
// concluded acknowledgement, which CycloneDX states inside the license
// object for a bare license and on the choice for an expression.
func isConcludedLicense(lc *cdx.LicenseChoice) bool {
	if lc.Acknowledgement != nil && *lc.Acknowledgement == cdx.LicenseAcknowledgementConcluded {
		return true
	}
	return lc.License != nil && lc.License.Acknowledgement == cdx.LicenseAcknowledgementConcluded
}

// licenseChoiceString returns the string form of a license choice, or an
// empty string when the choice states no license. An expression and a
// listed identifier are read as they are. A license that only has a name
// is read, in this order, as:
//
//   - The SPDX expression the name spells when it is one naming only
//     listed licenses, which older producers wrote in the name field.
//   - The listed identifier the name spells once restricted to the
//     characters a license reference admits, so "ZPL 2.1" is ZPL-2.1 and
//     "BSD-3-clause-SUN" is BSD-3-Clause-Sun. Only case and punctuation
//     may differ, the name is never mapped to a different identifier.
//   - A license reference minted from the name, marked so the serializer
//     can write it back as a name (see cdxformats.NamedLicenseRef).
//
// The second rule keeps the round trip stable: the serializer writes a
// minted reference back as the restricted name, which would otherwise be
// read as the identifier it spells the second time around.
// TODO(degradation): the license text and URL have no place in protobom
// and are dropped.
func licenseChoiceString(lc *cdx.LicenseChoice) string {
	if lc.Expression != "" {
		return lc.Expression
	}
	if lc.License == nil {
		return ""
	}
	if lc.License.ID != "" {
		return lc.License.ID
	}
	if expression, ok := licenselist.ListedExpression(lc.License.Name); ok {
		return expression
	}
	if id, ok := licenselist.ListedExpression(cdxformats.LicenseRefName(lc.License.Name)); ok {
		return id
	}
	return cdxformats.NamedLicenseRef(lc.License.Name)
}

// licenseChoicesToLicenseList returns a flat list of the declared license
// strings, combining expressions and IDs in one. Licenses marked with the
// concluded acknowledgement belong to the concluded license instead and are
// left out. This function should be part of a license package.
func (u *CDX) licenseChoicesToLicenseList(lcs *cdx.Licenses) []string {
	list := []string{}
	if lcs == nil {
		return list
	}
	for i := range *lcs {
		lc := &(*lcs)[i]
		if isConcludedLicense(lc) {
			continue
		}
		if s := licenseChoiceString(lc); s != "" {
			list = append(list, s)
		}
	}

	return list
}

// licenseChoicesToLicenseString takes the component license data and computes
// the concluded license expression: the licenses marked with the concluded
// acknowledgement or, when there are none, the concluded license derived
// from the declared entries (see cdxformats.DerivedConcludedLicense). It
// will return the license or expression verbatim if its just a single entry.
// This function is temporary and probably should be part of a more complete
// license package.
func (u *CDX) licenseChoicesToLicenseString(lcs *cdx.Licenses) string {
	if lcs == nil {
		return ""
	}
	var declared, concluded []string
	for i := range *lcs {
		lc := &(*lcs)[i]
		s := licenseChoiceString(lc)
		if s == "" {
			continue
		}
		if isConcludedLicense(lc) {
			concluded = append(concluded, s)
		} else {
			declared = append(declared, s)
		}
	}

	if len(concluded) > 0 {
		return cdxformats.DerivedConcludedLicense(concluded)
	}
	return cdxformats.DerivedConcludedLicense(declared)
}

// phaseToSBOMType converts a CycloneDX lifecycle phase to an SBOM document type
// note that most of the CycloneDX phases are not mapped to SBOM document types and they would be used as OTHER
// this is a temporary solution until we have a better mapping
// see: https://www.cisa.gov/sites/default/files/2023-04/sbom-types-document-508c.pdf
func (u *CDX) phaseToSBOMType(ph *cdx.LifecyclePhase) *sbom.DocumentType_SBOMType {
	phase := *ph
	switch phase {
	case cdx.LifecyclePhaseBuild:
		return sbom.DocumentType_BUILD.Enum()
	case cdx.LifecyclePhaseDecommission:
		return sbom.DocumentType_DECOMISSION.Enum()
	case cdx.LifecyclePhaseDesign:
		return sbom.DocumentType_DESIGN.Enum()
	case cdx.LifecyclePhaseDiscovery:
		return sbom.DocumentType_DISCOVERY.Enum()
	case cdx.LifecyclePhaseOperations:
		return sbom.DocumentType_DEPLOYED.Enum()
	case cdx.LifecyclePhasePreBuild:
		return sbom.DocumentType_SOURCE.Enum()
	case cdx.LifecyclePhasePostBuild:
		return sbom.DocumentType_ANALYZED.Enum()
	default:
		return nil
	}
}

// namedLifecycleToSBOMType returns the document type a named CycloneDX
// lifecycle stands for. Only the types the serializer writes as named
// lifecycles, because they have no predefined phase, are recognized. Any
// other name is a custom lifecycle and yields no type.
func namedLifecycleToSBOMType(name string) *sbom.DocumentType_SBOMType {
	switch strings.ToLower(name) {
	case "runtime":
		return sbom.DocumentType_RUNTIME.Enum()
	default:
		return nil
	}
}

// componentTypeToPurpose converts the protobom catalog of purposes to the cyclonedx
// component type.
// entityToPerson reads a CycloneDX organizational entity (a supplier, a
// manufacturer) as a person marked as an organization, its contacts under
// it. A nil entity reads as nil.
func (u *CDX) entityToPerson(entity *cdx.OrganizationalEntity) *sbom.Person {
	if entity == nil {
		return nil
	}
	person := &sbom.Person{
		Name:  entity.Name,
		IsOrg: true,
	}
	if entity.URL != nil && len(*entity.URL) > 0 {
		// TODO(degradation): protobom holds a single URL per person,
		// any additional entity URLs are dropped.
		person.Url = (*entity.URL)[0]
	}
	if entity.Contact != nil {
		for _, contact := range *entity.Contact {
			person.Contacts = append(person.Contacts, &sbom.Person{
				Name:  contact.Name,
				Email: contact.Email,
				Phone: contact.Phone,
			})
		}
	}
	return person
}

func (u *CDX) componentTypeToPurpose(cType cdx.ComponentType) sbom.Purpose {
	// CycloneDX 1.5 types: "application", "framework", "library", "container",
	// "platform", "operating-system", "device", "device-driver", "firmware",
	// "file", "machine-learning-model", "data"
	switch cType {
	case cdx.ComponentTypeApplication:
		return sbom.Purpose_APPLICATION
	case cdx.ComponentTypeFramework:
		return sbom.Purpose_FRAMEWORK
	case cdx.ComponentTypeLibrary:
		return sbom.Purpose_LIBRARY
	case cdx.ComponentTypeContainer:
		return sbom.Purpose_CONTAINER
	case cdx.ComponentTypePlatform:
		return sbom.Purpose_PLATFORM
	case cdx.ComponentTypeOS:
		return sbom.Purpose_OPERATING_SYSTEM
	case cdx.ComponentTypeDevice:
		return sbom.Purpose_DEVICE
	case cdx.ComponentTypeDeviceDriver:
		return sbom.Purpose_DEVICE_DRIVER
	case cdx.ComponentTypeFirmware:
		return sbom.Purpose_FIRMWARE
	case cdx.ComponentTypeFile:
		return sbom.Purpose_FILE
	case cdx.ComponentTypeMachineLearningModel:
		return sbom.Purpose_MACHINE_LEARNING_MODEL
	case cdx.ComponentTypeData:
		return sbom.Purpose_DATA
	default:
		return sbom.Purpose_UNKNOWN_PURPOSE
	}
}

// cdxHashAlgoToProtobomAlgo returns a protobom algorithm constant from a
// cyclonedx algorithm string
func (u *CDX) cdxHashAlgoToProtobomAlgo(cdxAlgo cdx.HashAlgorithm) sbom.HashAlgorithm {
	switch cdxAlgo {
	case cdx.HashAlgoMD5:
		return sbom.HashAlgorithm_MD5
	case cdx.HashAlgoSHA1:
		return sbom.HashAlgorithm_SHA1
	case cdx.HashAlgoSHA256:
		return sbom.HashAlgorithm_SHA256
	case cdx.HashAlgoSHA384:
		return sbom.HashAlgorithm_SHA384
	case cdx.HashAlgoSHA512:
		return sbom.HashAlgorithm_SHA512
	case cdx.HashAlgoSHA3_256:
		return sbom.HashAlgorithm_SHA3_256
	case cdx.HashAlgoSHA3_384:
		return sbom.HashAlgorithm_SHA3_384
	case cdx.HashAlgoSHA3_512:
		return sbom.HashAlgorithm_SHA3_512
	case cdx.HashAlgoBlake2b_256:
		return sbom.HashAlgorithm_BLAKE2B_256
	case cdx.HashAlgoBlake2b_384:
		return sbom.HashAlgorithm_BLAKE2B_384
	case cdx.HashAlgoBlake2b_512:
		return sbom.HashAlgorithm_BLAKE2B_512
	case cdx.HashAlgoBlake3:
		return sbom.HashAlgorithm_BLAKE3
	case cdx.HashAlgoStreebog256:
		return sbom.HashAlgorithm_STREEBOG_256
	case cdx.HashAlgoStreebog512:
		return sbom.HashAlgorithm_STREEBOG_512
	default:
		return sbom.HashAlgorithm_UNKNOWN
	}
}

// cdxExtRefTypeToProtobomType converts the cyclonedx references to our protobom
// enumarated values.
//
// Some values are missing in the CDX library that's why I'm creating them here.
// (I opened https://github.com/CycloneDX/cyclonedx-go/pull/129 to fix it)
func (u *CDX) cdxExtRefTypeToProtobomType(cdxExtRefType cdx.ExternalReferenceType) sbom.ExternalReference_ExternalReferenceType {
	switch cdxExtRefType {
	case cdx.ERTypeAttestation:
		return sbom.ExternalReference_ATTESTATION
	case cdx.ERTypeBOM:
		return sbom.ExternalReference_BOM
	case cdx.ERTypeBuildMeta:
		return sbom.ExternalReference_BUILD_META
	case cdx.ERTypeBuildSystem:
		return sbom.ExternalReference_BUILD_SYSTEM
	case cdx.ERTypeCertificationReport:
		return sbom.ExternalReference_CERTIFICATION_REPORT
	case cdx.ERTypeChat:
		return sbom.ExternalReference_CHAT
	case cdx.ERTypeCodifiedInfrastructure:
		return sbom.ExternalReference_CODIFIED_INFRASTRUCTURE
	case cdx.ERTypeComponentAnalysisReport:
		return sbom.ExternalReference_COMPONENT_ANALYSIS_REPORT
	case cdx.ExternalReferenceType("configuration"):
		return sbom.ExternalReference_CONFIGURATION
	case cdx.ERTypeDistributionIntake:
		return sbom.ExternalReference_DISTRIBUTION_INTAKE
	case cdx.ERTypeDistribution:
		return sbom.ExternalReference_DOWNLOAD
	case cdx.ERTypeDocumentation:
		return sbom.ExternalReference_DOCUMENTATION
	case cdx.ERTypeDynamicAnalysisReport:
		return sbom.ExternalReference_DYNAMIC_ANALYSIS_REPORT
	case cdx.ExternalReferenceType("evidence"):
		return sbom.ExternalReference_EVIDENCE
	case cdx.ExternalReferenceType("formulation"):
		return sbom.ExternalReference_FORMULATION
	case cdx.ERTypeIssueTracker:
		return sbom.ExternalReference_ISSUE_TRACKER
	case cdx.ERTypeLicense:
		return sbom.ExternalReference_LICENSE
	case cdx.ExternalReferenceType("log"):
		return sbom.ExternalReference_LOG
	case cdx.ERTypeMailingList:
		return sbom.ExternalReference_MAILING_LIST
	case cdx.ERTypeMaturityReport:
		return sbom.ExternalReference_MATURITY_REPORT
	case cdx.ExternalReferenceType("model-card"):
		return sbom.ExternalReference_MODEL_CARD
	case cdx.ERTypeOther:
		return sbom.ExternalReference_OTHER
	case cdx.ExternalReferenceType("poam"):
		return sbom.ExternalReference_POAM
	case cdx.ERTypeQualityMetrics:
		return sbom.ExternalReference_QUALITY_METRICS
	case cdx.ERTypeReleaseNotes:
		return sbom.ExternalReference_RELEASE_NOTES
	case cdx.ERTypeRiskAssessment:
		return sbom.ExternalReference_RISK_ASSESSMENT
	case cdx.ERTypeRuntimeAnalysisReport:
		return sbom.ExternalReference_RUNTIME_ANALYSIS_REPORT
	case cdx.ERTypeAdversaryModel:
		return sbom.ExternalReference_SECURITY_ADVERSARY_MODEL
	case cdx.ERTypeAdvisories:
		return sbom.ExternalReference_SECURITY_ADVISORY
	case cdx.ERTypeSecurityContact:
		return sbom.ExternalReference_SECURITY_CONTACT
	case cdx.ERTypePentestReport:
		return sbom.ExternalReference_SECURITY_PENTEST_REPORT
	case cdx.ERTypeThreatModel:
		return sbom.ExternalReference_SECURITY_THREAT_MODEL
	case cdx.ERTypeSocial:
		return sbom.ExternalReference_SOCIAL
	case cdx.ERTypeSourceDistribution:
		return sbom.ExternalReference_SOURCE_ARTIFACT
	case cdx.ERTypeRFC9116:
		// A security.txt file is the instructions for reporting
		// vulnerabilities, which is what a security policy reference is.
		return sbom.ExternalReference_SECURITY_POLICY
	case cdx.ERTypeStaticAnalysisReport:
		return sbom.ExternalReference_STATIC_ANALYSIS_REPORT
	case cdx.ERTypeSupport:
		return sbom.ExternalReference_SUPPORT
	case cdx.ERTypeVCS:
		return sbom.ExternalReference_VCS
	case cdx.ERTypeVulnerabilityAssertion:
		return sbom.ExternalReference_VULNERABILITY_ASSERTION
	case cdx.ERTypeExploitabilityStatement:
		return sbom.ExternalReference_VULNERABILITY_EXPLOITABILITY_ASSESSMENT
	case cdx.ERTypeWebsite:
		return sbom.ExternalReference_WEBSITE
	default:
		return sbom.ExternalReference_OTHER
	}
}
