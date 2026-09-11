// Copyright (c) 2026 Digiliza
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package binary

import (
	"errors"
	"io"
	"testing"
)

// binary8 encodes s as a Binary8 string token.
func binary8(s string) []byte {
	return append([]byte{252, byte(len(s))}, s...)
}

// emptyList is a List8 token holding zero nodes. read() returns it as
// []Node, so it stands in for any decoded value that is not a string.
var emptyList = []byte{248, 0}

// attrNode wraps value as the single attribute value of a minimal node,
// which is the shortest path from Unmarshal to the JID readers.
func attrNode(value []byte) []byte {
	out := []byte{248, 3}
	out = append(out, binary8("a")...)
	out = append(out, binary8("k")...)
	return append(out, value...)
}

// Every frame here used to panic rather than fail. That matters more than
// the wrong-value bug it looks like: Unmarshal runs on the NoiseSocket
// frame reader goroutine, which has no recover, so the panic took down the
// process and every session sharing it. The inputs are all reachable from
// the wire, so the decoder has to reject them as errors.
func TestUnmarshalRejectsCraftedFrames(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
	}{{
		name: "list where the node tag belongs",
		data: append([]byte{248, 1}, emptyList...),
	}, {
		name: "packed string flagged odd with no data",
		data: []byte{248, 1, 255, 128},
	}, {
		name: "list in the JID pair user slot",
		data: attrNode(append(append([]byte{250}, emptyList...), binary8("s")...)),
	}, {
		name: "list in the JID pair server slot",
		data: attrNode(append(append([]byte{250}, binary8("u")...), emptyList...)),
	}, {
		name: "list in the AD JID user slot",
		data: attrNode(append([]byte{247, 0, 0}, emptyList...)),
	}, {
		name: "list in the FB JID user slot",
		data: attrNode(append(append(append([]byte{246}, emptyList...), 0, 0), binary8("msgr")...)),
	}, {
		name: "list in the interop JID user slot",
		data: attrNode(append(append(append([]byte{245}, emptyList...), 0, 0, 0, 0), binary8("interop")...)),
	}} {
		t.Run(test.name, func(t *testing.T) {
			node, err := Unmarshal(test.data)
			if err == nil {
				t.Fatalf("expected an error, got node %v", node)
			}
		})
	}
}

// Unpack reads data[0] before looking at the length, so an empty frame
// panicked on the same goroutine.
func TestUnpackRejectsEmptyFrame(t *testing.T) {
	if _, err := Unpack(nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
}
