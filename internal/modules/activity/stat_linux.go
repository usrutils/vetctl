// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package activity

import (
	"io/fs"
	"syscall"
	"time"
)

// statExtra returns the inode change time and owner UID of fi.
func statExtra(fi fs.FileInfo) (ctime time.Time, uid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, 0, false
	}
	return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)), int(st.Uid), true
}
