//go:build !linux

package main

import "fmt"

// runFirewallReadCLI: only Linux's firewalls keep their rules from an
// account that is not root; elsewhere there is nothing to set up.
func runFirewallReadCLI(args []string) int {
	if fwSupported {
		fmt.Println("Not needed here: the helper reads this system's firewall without administrator rights.")
	} else {
		fmt.Println("The helper does not read this system's firewall.")
	}
	return 0
}

func fwUninstall()             {}
func fwUninstallLines() string { return "" }
