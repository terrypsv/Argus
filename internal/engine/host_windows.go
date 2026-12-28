//go:build windows

package engine

func platformString() string {
	if s := interroger("cmd", "/c", "ver"); s != "" {
		return s
	}
	// Fallback via PowerShell CIM.
	if s := interroger("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-CimInstance Win32_OperatingSystem).Caption"); s != "" {
		return s
	}
	return "Windows"
}

func kernelString() string {
	if s := interroger("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"[System.Environment]::OSVersion.Version.ToString()"); s != "" {
		return "Windows NT " + s
	}
	return "Windows NT"
}
