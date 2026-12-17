// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/protobom/protobom/pkg/formats"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/protobom/protobom/pkg/writer"
)

// TestRoundTripCDXWithoutTimestamp checks that a CycloneDX document that
// states no timestamp is not dated at the Unix epoch when it is written. The
// CycloneDX timestamp is optional, so it is left out; SPDX requires a
// creation date, so a document that says nothing is dated when it is written.
func TestRoundTripCDXWithoutTimestamp(t *testing.T) {
	const data = `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
		"components":[{"type":"library","bom-ref":"a","name":"a"}]}`

	doc, err := reader.New().ParseStream(strings.NewReader(data))
	require.NoError(t, err)
	require.Nil(t, doc.GetMetadata().GetDate())

	write := func(format formats.Format) []byte {
		var buf bytes.Buffer
		require.NoError(t, writer.New().WriteStreamWithOptions(
			doc, &buf, &writer.Options{Format: format},
		))
		return buf.Bytes()
	}

	t.Run("cdx", func(t *testing.T) {
		out := write(formats.CDX15JSON)
		require.NotContains(t, string(out), "1970-01-01")
		require.NotContains(t, string(out), `"timestamp"`)
	})

	t.Run("spdx", func(t *testing.T) {
		before := time.Now().Add(-time.Minute)
		out := write(formats.SPDX23JSON)
		require.NotContains(t, string(out), "1970-01-01")

		var parsed struct {
			CreationInfo struct {
				Created string `json:"created"`
			} `json:"creationInfo"`
		}
		require.NoError(t, json.Unmarshal(out, &parsed))
		created, err := time.Parse(time.RFC3339, parsed.CreationInfo.Created)
		require.NoError(t, err)
		require.True(t, created.After(before), "created %s is not recent", created)
	})
}
