package mitm

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
)

var (
	errWSProtocol = errors.New("websocket protocol violation")
	errWSTooLarge = errors.New("websocket message over its limit")
)

// wsHandler sees each control frame as it arrives, between the frames of a message.
type wsHandler func(op byte, payload []byte) error

// readWSMessage reads one whole data message, passing control frames to onControl and calling beforeFrame ahead of every frame.
// masked is whether every frame must be masked (a client's); a set RSV bit, a binary message or one over limit is refused.
func readWSMessage(r *bufio.Reader, masked bool, limit int64, beforeFrame func(), onControl wsHandler) ([]byte, error) {
	var msg []byte
	started := false
	for {
		beforeFrame()
		fin, op, payload, err := readWSFrame(r, masked, limit-int64(len(msg)))
		if err != nil {
			return nil, err
		}
		switch {
		case op >= 0x8:
			if err := onControl(op, payload); err != nil {
				return nil, err
			}
			continue
		case op == wsOpText && !started, op == 0 && started:
			started = true
			msg = append(msg, payload...)
		default:
			return nil, errWSProtocol
		}
		if fin {
			return msg, nil
		}
	}
}

// readWSFrame reads one frame and unmasks it; limit bounds a data frame's payload.
func readWSFrame(r *bufio.Reader, masked bool, limit int64) (bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin, op := hdr[0]&0x80 != 0, hdr[0]&0x0F
	n := uint64(hdr[1] & 0x7F)
	if hdr[0]&0x70 != 0 || (hdr[1]&0x80 != 0) != masked || (op >= 0x3 && op <= 0x7) || op >= 0xB {
		return false, 0, nil, errWSProtocol
	}
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	control := op >= 0x8
	if control && (!fin || n > 125) {
		return false, 0, nil, errWSProtocol
	}
	if !control && (limit < 0 || n > uint64(limit)) {
		return false, 0, nil, errWSTooLarge
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return fin, op, payload, nil
}

// writeWSFrame writes payload as one final frame, masked with a fresh key when mask is set (a client's frames must be).
func writeWSFrame(w io.Writer, op byte, payload []byte, mask bool) error {
	frame := []byte{0x80 | op}
	bit := byte(0)
	if mask {
		bit = 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		frame = append(frame, bit|byte(n))
	case n <= 0xFFFF:
		frame = binary.BigEndian.AppendUint16(append(frame, bit|126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, bit|127), uint64(n))
	}
	body := payload
	if mask {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		frame = append(frame, key[:]...)
		body = make([]byte, len(payload))
		for i := range payload {
			body[i] = payload[i] ^ key[i%4]
		}
	}
	_, err := w.Write(append(frame, body...))
	return err
}

// slackVerdict is what the broker does with one Socket Mode message from Slack.
type slackVerdict int

const (
	slackForward slackVerdict = iota // relay it to the worker
	slackDrop                        // keep it from the worker, acknowledging its envelope so Slack does not resend it
)

// slackEnvelope is the part of a Socket Mode message the broker reads; Slack's own JSON, never the worker's.
type slackEnvelope struct {
	Type                   string          `json:"type"`
	EnvelopeID             string          `json:"envelope_id"`
	AcceptsResponsePayload bool            `json:"accepts_response_payload"`
	Payload                json.RawMessage `json:"payload"`
}

var slackEnvelopeID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// slackInbound decides a message from Slack: hello and disconnect pass, and an event, command or interaction passes only
// when every channel it names is listed and it names at least one. Anything else is dropped; an unreadable message is refused.
func slackInbound(msg []byte, channels []string) (slackVerdict, slackEnvelope, error) {
	var env slackEnvelope
	if err := json.Unmarshal(msg, &env); err != nil {
		return slackDrop, env, errWSProtocol
	}
	if env.EnvelopeID != "" && !slackEnvelopeID.MatchString(env.EnvelopeID) {
		return slackDrop, env, errWSProtocol
	}
	switch env.Type {
	case "hello", "disconnect":
		if env.EnvelopeID != "" {
			return slackDrop, env, nil
		}
		return slackForward, env, nil
	case "events_api", "slash_commands", "interactive":
	default:
		return slackDrop, env, nil
	}
	if env.EnvelopeID == "" {
		return slackDrop, env, nil
	}
	named := slackChannelsNamed(env.Type, env.Payload)
	if len(named) == 0 {
		return slackDrop, env, nil
	}
	for _, c := range named {
		if !slices.Contains(channels, c) {
			return slackDrop, env, nil
		}
	}
	return slackForward, env, nil
}

// slackChannelsNamed collects the channel IDs where Slack puts them for each envelope type; an unexpected shape names none.
func slackChannelsNamed(kind string, payload json.RawMessage) []string {
	var p struct {
		ChannelID string          `json:"channel_id"`
		Channel   json.RawMessage `json:"channel"`
		Container struct {
			ChannelID string `json:"channel_id"`
		} `json:"container"`
		Event *struct {
			Channel   json.RawMessage `json:"channel"`
			ChannelID string          `json:"channel_id"`
			Item      struct {
				Channel string `json:"channel"`
			} `json:"item"`
		} `json:"event"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	var out []string
	add := func(id string) {
		if id != "" {
			out = append(out, id)
		}
	}
	switch kind {
	case "events_api":
		if p.Event == nil {
			return nil
		}
		add(channelField(p.Event.Channel))
		add(p.Event.ChannelID)
		add(p.Event.Item.Channel)
	case "slash_commands":
		add(p.ChannelID)
	case "interactive":
		add(channelField(p.Channel))
		add(p.Container.ChannelID)
	}
	return out
}

// channelField reads a channel given as its ID or as an object holding one; any other shape reads as a channel no list holds.
func channelField(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return id
	}
	var obj struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &obj) == nil && obj.ID != "" {
		return obj.ID
	}
	return "unreadable"
}

// slackAck is the one message a worker may send: an acknowledgement of an envelope it was given, with a reply only where Slack takes one.
type slackAck struct {
	EnvelopeID string          `json:"envelope_id"`
	Payload    json.RawMessage `json:"payload"`
}

// parseSlackAck reads a worker's message as an acknowledgement; any other key, a non-object payload or a reply Slack does not take is refused.
func parseSlackAck(msg []byte, acceptsPayload func(id string) (bool, bool)) (id string, reply bool, err error) {
	keys, err := uniqueJSONObject(msg)
	if err != nil {
		return "", false, errWSProtocol
	}
	for k := range keys {
		if k != "envelope_id" && k != "payload" {
			return "", false, errWSProtocol
		}
	}
	var ack slackAck
	if json.Unmarshal(msg, &ack) != nil || !slackEnvelopeID.MatchString(ack.EnvelopeID) {
		return "", false, errWSProtocol
	}
	accepts, pending := acceptsPayload(ack.EnvelopeID)
	if !pending {
		return "", false, errWSProtocol
	}
	if len(ack.Payload) > 0 && string(ack.Payload) != "null" {
		fields, err := uniqueJSONObject(ack.Payload)
		if err != nil || (len(fields) > 0 && !accepts) {
			return "", false, errWSProtocol
		}
		reply = len(fields) > 0
	}
	return ack.EnvelopeID, reply, nil
}

// uniqueJSONObject reads a JSON object's top-level keys, refusing a repeated key, which two parsers could read differently.
func uniqueJSONObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errWSProtocol
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, errWSProtocol
		}
		if _, dup := out[key]; dup {
			return nil, errWSProtocol
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errWSProtocol
		}
		out[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errWSProtocol
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errWSProtocol
	}
	return out, nil
}
