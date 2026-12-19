//go:build !(linux || darwin || freebsd || windows)

package main

import "net"

// No session to give on this system: "ssh" is not a service here.
const meshSSHHere = false

const sshSftpArg = "sftp-server"

const (
	sshAgentSub = "subnsub-agent"
	sshAgentArg = "agent-server"
)

func meshSSHServe(net.Conn) {}

func meshSSHStop() {}

func runSftpServerCLI() int { return 2 }

func runAgentServerCLI() int { return 2 }

func runMcpCLI([]string) int {
	warnf("not on this system")
	return 1
}
