package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var errCBOR = errors.New("webauthn: malformed CBOR")

const maxDepth = 16

type decoder struct {
	b   []byte
	pos int
}

func decodeCBOR(b []byte) (any, int, error) {
	d := &decoder{b: b}
	v, err := d.value(0)
	if err != nil {
		return nil, 0, err
	}
	return v, d.pos, nil
}

func (d *decoder) head() (major byte, arg uint64, err error) {
	if d.pos >= len(d.b) {
		return 0, 0, errCBOR
	}
	ib := d.b[d.pos]
	d.pos++
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		if d.pos+1 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(d.b[d.pos])
		d.pos++
	case info == 25:
		if d.pos+2 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(binary.BigEndian.Uint16(d.b[d.pos:]))
		d.pos += 2
	case info == 26:
		if d.pos+4 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = uint64(binary.BigEndian.Uint32(d.b[d.pos:]))
		d.pos += 4
	case info == 27:
		if d.pos+8 > len(d.b) {
			return 0, 0, errCBOR
		}
		arg = binary.BigEndian.Uint64(d.b[d.pos:])
		d.pos += 8
	default:
		return 0, 0, fmt.Errorf("%w: indefinite or reserved length", errCBOR)
	}
	return major, arg, nil
}

func (d *decoder) bytes(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)-d.pos) {
		return nil, errCBOR
	}
	out := d.b[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return out, nil
}

func (d *decoder) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nested too deep", errCBOR)
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2:
		b, err := d.bytes(arg)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), b...), nil
	case 3:
		b, err := d.bytes(arg)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(len(d.b)) {
			return nil, errCBOR
		}
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("%w: unsupported map key", errCBOR)
			}
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("%w: duplicate map key", errCBOR)
			}
			out[k] = v
		}
		return out, nil
	case 6:
		return d.value(depth + 1)
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		}
		return nil, fmt.Errorf("%w: unsupported simple value", errCBOR)
	}
	return nil, errCBOR
}
