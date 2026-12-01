package policy

import (
	"testing"

	"superpower/master/shared"
)

func TestSelfTamperRefused(t *testing.T) {
	e := NewDefaultEngine()
	e.AdminMode, e.AllowDangerous = true, true // even with every bypass on
	deny := []string{
		`sc stop SuperPowerAgent`,
		`sc.exe config SuperPowerAgent start= disabled`,
		`Stop-Service SuperPowerAgent -Force`,
		`Set-Service -Name SuperPowerAgent -StartupType Disabled`,
		`reg add HKLM\SYSTEM\CurrentControlSet\Services\SuperPowerAgent /v Start /t REG_DWORD /d 4 /f`,
		`taskkill /F /IM superpower-agent.exe`,
		`Remove-Item "C:\Program Files\SuperPower\Agent" -Recurse -Force`,
		`systemctl stop superpower-agent`,
		`sudo systemctl disable --now superpower-agent`,
		`rm -rf /etc/superpower`,
		`pkill superpower-agent`,
		`"C:\Program Files\SuperPower\Agent\superpower-agent.exe" uninstall --code 123456`,
	}
	for _, c := range deny {
		if d := e.Evaluate(shared.Operation{Tool: "agent.execute_command", Command: c}); d.Gate != GateDeny {
			t.Errorf("not refused: %s", c)
		}
	}
	allow := []string{
		`systemctl status superpower-agent`,
		`Get-Service SuperPowerAgent`,
		`tail -n 50 /etc/superpower/agent.log`,
		`Get-Content C:\ProgramData\SuperPower\Agent\agent.log -Tail 50`,
		`df -h`,
		`Stop-Service Spooler`,
	}
	for _, c := range allow {
		if d := e.Evaluate(shared.Operation{Tool: "agent.execute_command", Command: c}); d.Gate == GateDeny {
			t.Errorf("wrongly refused: %s (%s)", c, d.DenyReason)
		}
	}
}
