package dns

import (
	"crypto"
	"errors"
	"testing"
	"time"
)

// sig0TestKey generates a KEY and its signer for alg.
func sig0TestKey(t *testing.T, name string, alg uint8) (*KEY, crypto.Signer) {
	t.Helper()
	keyrr := &KEY{DNSKEY: DNSKEY{
		Hdr:       RR_Header{Name: name, Rrtype: TypeKEY, Class: ClassINET},
		Algorithm: alg,
	}}
	bits := 256
	switch alg {
	case ECDSAP384SHA384:
		bits = 384
	case RSASHA256:
		bits = 2048
	}
	pk, err := keyrr.Generate(bits)
	if err != nil {
		t.Fatalf("generate %s key: %v", AlgorithmToString[alg], err)
	}
	return keyrr, pk.(crypto.Signer)
}

func sig0TestSIG(keyrr *KEY) *SIG {
	now := uint32(time.Now().Unix())
	return &SIG{RRSIG: RRSIG{
		Algorithm:  keyrr.Algorithm,
		Inception:  now - 120,
		Expiration: now + 180,
		KeyTag:     keyrr.KeyTag(),
		SignerName: keyrr.Hdr.Name,
	}}
}

// lastSIG returns the SIG RR at the end of the packed message wire.
func lastSIG(t *testing.T, wire []byte) *SIG {
	t.Helper()
	m := new(Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack signed message: %v", err)
	}
	if len(m.Extra) == 0 {
		t.Fatal("signed message has no additional records")
	}
	sig, ok := m.Extra[len(m.Extra)-1].(*SIG)
	if !ok {
		t.Fatalf("last additional record is %T, want *SIG", m.Extra[len(m.Extra)-1])
	}
	return sig
}

// TestSIG0ResponseCoversTheQuery checks RFC 2931 section 3.1 for a SIG(0) on a
// response: "data = RDATA | full query | response - SIG(0)". The response
// verifies over the query it answers, and over nothing else.
func TestSIG0ResponseCoversTheQuery(t *testing.T) {
	for _, alg := range []uint8{ED25519, ECDSAP256SHA256, ECDSAP384SHA384, RSASHA256} {
		algstr := AlgorithmToString[alg]
		t.Run(algstr, func(t *testing.T) {
			childKey, childSigner := sig0TestKey(t, "child.example.", alg)
			recvKey, recvSigner := sig0TestKey(t, "receiver.example.", alg)

			// The request: an UPDATE signed by the child (a request SIG(0)).
			req := new(Msg)
			req.SetUpdate("example.")
			req.SetEdns0(1232, false)
			query, err := sig0TestSIG(childKey).Sign(childSigner, req)
			if err != nil {
				t.Fatalf("sign request: %v", err)
			}
			if err := lastSIG(t, query).Verify(childKey, query); err != nil {
				t.Fatalf("request SIG(0) does not verify: %v", err)
			}

			// The response, signed by the receiver over the query as received.
			reqMsg := new(Msg)
			if err := reqMsg.Unpack(query); err != nil {
				t.Fatalf("unpack request: %v", err)
			}
			resp := new(Msg)
			resp.SetReply(reqMsg)
			resp.SetEdns0(1232, false)
			respWire, err := sig0TestSIG(recvKey).SignResponse(recvSigner, resp, query)
			if err != nil {
				t.Fatalf("sign response: %v", err)
			}
			sig := lastSIG(t, respWire)

			if err := sig.VerifyResponse(recvKey, respWire, query); err != nil {
				t.Errorf("response does not verify over the query it answers: %v", err)
			}

			// A different query: the response does not belong to it.
			other := make([]byte, len(query))
			copy(other, query)
			other[0] ^= 0xff // message ID
			if err := sig.VerifyResponse(recvKey, respWire, other); err == nil {
				t.Error("response verified over a query it does not answer")
			}

			// Checked as a request SIG(0), without the query, it must fail.
			if err := sig.Verify(recvKey, respWire); err == nil {
				t.Error("response SIG(0) verified without the query")
			}

			// An altered response must fail.
			altered := make([]byte, len(respWire))
			copy(altered, respWire)
			altered[3] ^= 0x0f // rcode
			if err := sig.VerifyResponse(recvKey, altered, query); err == nil {
				t.Error("altered response verified")
			}
		})
	}
}

// TestSIG0ResponseNeedsAQuery: signing or verifying a response without the
// query is refused rather than silently treated as a request SIG(0).
func TestSIG0ResponseNeedsAQuery(t *testing.T) {
	key, signer := sig0TestKey(t, "receiver.example.", ED25519)
	resp := new(Msg)
	resp.SetQuestion("example.", TypeSOA)
	resp.Response = true
	if _, err := sig0TestSIG(key).SignResponse(signer, resp, nil); !errors.Is(err, ErrBuf) {
		t.Errorf("SignResponse with no query: err = %v, want ErrBuf", err)
	}
	wire, err := sig0TestSIG(key).Sign(signer, resp)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := lastSIG(t, wire).VerifyResponse(key, wire, nil); !errors.Is(err, ErrBuf) {
		t.Errorf("VerifyResponse with no query: err = %v, want ErrBuf", err)
	}
}

// TestSIG0ResponseToAnUnsignedQuery: the query need not carry a SIG(0).
func TestSIG0ResponseToAnUnsignedQuery(t *testing.T) {
	key, signer := sig0TestKey(t, "receiver.example.", ED25519)
	req := new(Msg)
	req.SetQuestion("example.", TypeSOA)
	query, err := req.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	resp := new(Msg)
	resp.SetReply(req)
	wire, err := sig0TestSIG(key).SignResponse(signer, resp, query)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	if err := lastSIG(t, wire).VerifyResponse(key, wire, query); err != nil {
		t.Errorf("response to an unsigned query does not verify: %v", err)
	}
}
