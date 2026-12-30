package evidence

import (
	"golang.org/x/sys/windows"
	"time"
)

func PeerImage(pid uint32, start time.Time) (Image, bool) {
	var empty Image
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return empty, false
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil || !start.Equal(time.Unix(0, created.Nanoseconds())) {
		return empty, false
	}
	buf := make([]uint16, 261)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return empty, false
	}
	path := windows.UTF16ToString(buf[:n])
	digest, e := LocalFingerprint(path)
	if e != nil || len(digest) != 64 {
		return empty, false
	}
	return Image{Path: path, Digest: digest}, true
}
