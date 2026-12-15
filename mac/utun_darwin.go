package main

import (
	"golang.org/x/sys/unix"
	"os"
)

func openTunnel() (*os.File, error) {
	const control = 2 // SYSPROTO_CONTROL
	fd, e := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, control)
	if e != nil {
		return nil, e
	}
	unix.CloseOnExec(fd)
	var ctl unix.CtlInfo
	copy(ctl.Name[:], "com.apple.net.utun_control")
	if e = unix.IoctlCtlInfo(fd, &ctl); e == nil {
		e = unix.Connect(fd, &unix.SockaddrCtl{ID: ctl.Id})
	}
	var name string
	if e == nil {
		name, e = unix.GetsockoptString(fd, control, 2)
	} // UTUN_OPT_IFNAME
	if e == nil {
		e = unix.SetNonblock(fd, true)
	}
	if e != nil {
		unix.Close(fd)
		return nil, e
	}
	return os.NewFile(uintptr(fd), name), nil
}
