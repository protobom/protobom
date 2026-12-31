// SPDX-FileCopyrightText: Copyright 2026 The Protobom Authors
// SPDX-License-Identifier: Apache-2.0

package unserializers

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestUnserializeDocumentDate checks the date a document is read with. The
// timestamp is optional in CycloneDX, and a document that does not state one
// has no date: it must not be read as one at the Unix epoch, which every
// format written from it would then carry.
func TestUnserializeDocumentDate(t *testing.T) {
	for name, tc := range map[string]struct {
		metadata string // the JSON metadata member, empty for none
		expected *time.Time
	}{
		"no metadata":  {``, nil},
		"no timestamp": {`"metadata": {"component": {"bom-ref": "root", "type": "application", "name": "root"}},`, nil},
		"empty":        {`"metadata": {"timestamp": ""},`, nil},
		"unparseable":  {`"metadata": {"timestamp": "yesterday"},`, nil},
		"stated": {
			`"metadata": {"timestamp": "2026-08-01T10:00:00Z"},`,
			ptr(time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)),
		},
		"stated with an offset": {
			`"metadata": {"timestamp": "2026-08-01T12:00:00+02:00"},`,
			ptr(time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)),
		},
	} {
		t.Run(name, func(t *testing.T) {
			data := `{"bomFormat": "CycloneDX", "specVersion": "1.5", ` + tc.metadata + ` "version": 1}`
			cdxu := NewCDX(cdxUnserializerTestVersion, cdxUnserializerTestEncoding)
			doc, err := cdxu.Unserialize(strings.NewReader(data), nil, nil)
			require.NoError(t, err)
			if tc.expected == nil {
				require.Nil(t, doc.Metadata.Date)
				return
			}
			require.NotNil(t, doc.Metadata.Date)
			require.True(t, tc.expected.Equal(doc.Metadata.Date.AsTime()))
		})
	}
}

func ptr[T any](v T) *T { return &v }
