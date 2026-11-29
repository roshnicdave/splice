package splice

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

const maxFrame = 4096

type message struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
	Session string `json:"session,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Conn    string `json:"conn,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Error   string `json:"error,omitempty"`
}

func writeMessage(w io.Writer, m message) error {
	m.Version = 1
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > maxFrame {
		return errors.New("frame too large")
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	_, err = io.Copy(w, bytes.NewReader(append(frame, b...)))
	return err
}

func readMessage(r io.Reader) (message, error) {
	var m message
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return m, err
	}
	if size == 0 || size > maxFrame {
		return m, errors.New("invalid frame size")
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return m, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, err
	}
	if d.Decode(new(any)) != io.EOF || m.Version != 1 {
		return m, errors.New("invalid protocol version or frame")
	}
	if m.Error != "" {
		return m, errors.New(m.Error)
	}
	return m, nil
}

func exchange(c io.ReadWriter, m message, want string) (message, error) {
	if err := writeMessage(c, m); err != nil {
		return message{}, err
	}
	r, err := readMessage(c)
	if err == nil && r.Op != want {
		err = errors.New("unexpected protocol response")
	}
	return r, err
}
