//go:build darwin

package engine

import "strings"

func kernelString() string {
	v := interroger("uname", "-sr")
	if v == "" {
		return "Darwin (unknown)"
	}
	return v
}

func platformString() string {
	name := interroger("sw_vers", "-productName")
	ver := interroger("sw_vers", "-productVersion")
	build := interroger("sw_vers", "-buildVersion")
	p := strings.TrimSpace(name + " " + ver)
	if build != "" {
		p += " (" + build + ")"
	}
	if strings.TrimSpace(p) == "" {
		return "macOS"
	}
	return p
}
