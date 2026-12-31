// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package activity

import (
	"io/fs"
	"time"
)

// statExtra is only implemented on Linux; elsewhere (development builds)
// the ctime and owner are left out.
func statExtra(fs.FileInfo) (ctime time.Time, uid int, ok bool) {
	return time.Time{}, 0, false
}
