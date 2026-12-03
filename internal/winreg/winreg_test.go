package winreg

import "testing"

func TestExpand(t *testing.T) {
	env := map[string]string{"SystemDrive": `C:`, "X": "y"}
	get := func(k string) string { return env[k] }
	for in, want := range map[string]string{
		`%SystemDrive%\ProgramData`: `C:\ProgramData`,
		`%X%%X%`:                    `yy`,
		`a%Unknown%b`:               `a%Unknown%b`,
		`100%`:                      `100%`,
		`%%X%`:                      `%y`,
		`no vars`:                   `no vars`,
	} {
		if got := expand(in, get); got != want {
			t.Errorf("expand(%q) = %q, want %q", in, got, want)
		}
	}
}
