package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"inet.af/wf"
)

// Prefix of the native FWPM_FILTER0 down to action.type. Read only the
// object identified by our own GUID, from a second engine session.
type wfpBlob struct {
	Size uint32
	Data *uint16
}
type wfpValue struct {
	Kind uint32
	Data uintptr
}
type wfpCondition struct {
	Field wf.FieldID
	Match wf.MatchType
	Value wfpValue
}
type wfpFilter struct {
	Key        windows.GUID
	Display    [2]*uint16
	Flags      uint32
	Provider   *windows.GUID
	Blob       wfpBlob
	Layer      wf.LayerID
	Sub        windows.GUID
	Weight     wfpValue
	Count      uint32
	Conditions *wfpCondition
	Action     wf.Action
}

func (r *dynamicRule) readBack() (result error) {
	if unsafe.Sizeof(uintptr(0)) != 8 || unsafe.Offsetof(wfpFilter{}.Action) != 128 || unsafe.Sizeof(wfpCondition{}) != 40 {
		return errors.New("unsupported WFP layout")
	}
	var engine windows.Handle
	rc, _, _ := fwpm.NewProc("FwpmEngineOpen0").Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&engine)))
	if rc != 0 {
		return fmt.Errorf("open readback engine %#x", rc)
	}
	defer func() {
		if rc, _, _ := fwpm.NewProc("FwpmEngineClose0").Call(uintptr(engine)); rc != 0 {
			result = errors.Join(result, fmt.Errorf("close readback engine %#x", rc))
		}
	}()
	var f *wfpFilter
	rc, _, _ = fwpm.NewProc("FwpmFilterGetByKey0").Call(uintptr(engine), uintptr(unsafe.Pointer(&r.id)), uintptr(unsafe.Pointer(&f)))
	if rc != 0 || f == nil {
		return fmt.Errorf("read back filter %#x", rc)
	}
	defer fwpm.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&f)))
	layer := wf.LayerALEAuthConnectV4
	if r.ip.Is6() {
		layer = wf.LayerALEAuthConnectV6
	}
	want := uint32(2)
	if r.app != "" {
		want++
	}
	if f.Key != r.id || f.Sub != r.id || f.Layer != layer || f.Action != wf.ActionBlock || f.Flags&0x23 != 0 || f.Count != want || f.Conditions == nil {
		return errors.New("unexpected WFP rule identity, action or conditions")
	}
	seen := map[wf.FieldID]bool{}
	for _, c := range unsafe.Slice(f.Conditions, int(f.Count)) {
		if seen[c.Field] || c.Match != wf.MatchTypeEqual {
			return errors.New("duplicate or non-exact WFP match")
		}
		seen[c.Field] = true
		v := c.Value
		switch c.Field {
		case wf.FieldIPProtocol:
			if v.Kind != 1 || uint8(v.Data) != 6 {
				return errors.New("TCP condition mismatch")
			}
		case wf.FieldIPRemoteAddress:
			if r.ip.Is4() {
				a := r.ip.As4()
				if v.Kind != 3 || uint32(v.Data) != binary.BigEndian.Uint32(a[:]) {
					return errors.New("IPv4 condition mismatch")
				}
			} else {
				if v.Kind != 11 || v.Data == 0 || **(**[16]byte)(unsafe.Pointer(&v.Data)) != r.ip.As16() {
					return errors.New("IPv6 condition mismatch")
				}
			}
		case wf.FieldALEAppID:
			app, e := wf.AppID(r.app)
			if r.app == "" || e != nil || v.Kind != 12 || v.Data == 0 {
				return errors.New("application condition missing")
			}
			blob := *(**wfpBlob)(unsafe.Pointer(&v.Data))
			if blob.Data == nil || blob.Size > 65536 || blob.Size%2 != 0 || windows.UTF16ToString(unsafe.Slice(blob.Data, int(blob.Size/2))) != app {
				return errors.New("application condition mismatch")
			}
		default:
			return errors.New("unexpected WFP field")
		}
	}
	return nil
}
