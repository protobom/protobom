// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/protobom/protobom/pkg/sbom"
	"github.com/protobom/protobom/pkg/writer"
)

// TestCDXComponentAuthor checks that the author of a component survives the
// versions of CycloneDX before 1.6, which state it as the author string, in
// the conversion to SPDX and back to CycloneDX.
func TestCDXComponentAuthor(t *testing.T) {
	const data = `{"bomFormat":"CycloneDX","specVersion":"1.4","version":1,
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"root"}},
		"components":[{"type":"library","bom-ref":"a","name":"a","version":"1",
		"author":"Jane Author <jane@example.com>"}],
		"dependencies":[{"ref":"root","dependsOn":["a"]}]}`

	doc, err := reader.New().ParseStream(strings.NewReader(data))
	require.NoError(t, err)
	want := []*sbom.Person{{Name: "Jane Author", Email: "jane@example.com"}}
	require.Equal(t, want, doc.GetNodeList().GetNodeByID("a").Originators)

	write := func(format formats.Format) []byte {
		var buf bytes.Buffer
		require.NoError(t, writer.New().WriteStreamWithOptions(
			doc, &buf, &writer.Options{Format: format},
		))
		return buf.Bytes()
	}

	t.Run("cdx before 1.6 states the author string", func(t *testing.T) {
		for _, format := range []formats.Format{formats.CDX14JSON, formats.CDX15JSON} {
			out := write(format)
			var parsed struct {
				Components []struct {
					Author  string `json:"author"`
					Authors any    `json:"authors"`
				} `json:"components"`
			}
			require.NoError(t, json.Unmarshal(out, &parsed))
			require.Len(t, parsed.Components, 1)
			require.Equal(t, "Jane Author <jane@example.com>", parsed.Components[0].Author)
			require.Nil(t, parsed.Components[0].Authors)

			reread, err := reader.New().ParseStream(bytes.NewReader(out))
			require.NoError(t, err)
			require.Equal(t, want, reread.GetNodeList().GetNodeByID("a").Originators)
		}
	})

	t.Run("cdx 1.6 states the authors list", func(t *testing.T) {
		out := write(formats.CDX16JSON)
		var parsed struct {
			Components []struct {
				Author  string `json:"author"`
				Authors []struct {
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"authors"`
			} `json:"components"`
		}
		require.NoError(t, json.Unmarshal(out, &parsed))
		require.Len(t, parsed.Components, 1)
		require.Empty(t, parsed.Components[0].Author)
		require.Len(t, parsed.Components[0].Authors, 1)
		require.Equal(t, "Jane Author", parsed.Components[0].Authors[0].Name)
		require.Equal(t, "jane@example.com", parsed.Components[0].Authors[0].Email)
	})

	t.Run("spdx states the originator", func(t *testing.T) {
		var parsed struct {
			Packages []struct {
				Name       string `json:"name"`
				Originator string `json:"originator"`
			} `json:"packages"`
		}
		require.NoError(t, json.Unmarshal(write(formats.SPDX23JSON), &parsed))
		originators := map[string]string{}
		for _, p := range parsed.Packages {
			originators[p.Name] = p.Originator
		}
		require.Equal(t, map[string]string{
			"root": "",
			"a":    "Person: Jane Author (jane@example.com)",
		}, originators)
	})
}
