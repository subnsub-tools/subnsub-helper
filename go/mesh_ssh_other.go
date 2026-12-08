//go:build !(linux || darwin || freebsd || windows)

package main

import "net"

// No session to give on this system: "ssh" is not a service here.
const meshSSHHere = false

const sshSftpArg = "sftp-server"

func meshSSHServe(net.Conn) {}

func meshSSHStop() {}

func runSftpServerCLI() int { return 2 }
