package diskquota

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"w3panel/internal/rootop"
	"w3panel/internal/system"
)

// Les constantes du panneau suivent celles de w3panel-root.
func TestConstantsMatchRootop(t *testing.T) {
	for _, p := range [][2]string{
		{StateActive, rootop.QuotaActive}, {StateInactive, rootop.QuotaInactive}, {StatePartial, rootop.QuotaPartial}, {StateUnsupported, rootop.QuotaUnsupported},
		{ReasonContainer, rootop.QuotaReasonContainer}, {ReasonFSType, rootop.QuotaReasonFSType}, {ReasonTools, rootop.QuotaReasonTools},
		{ReasonFstab, rootop.QuotaReasonFstab}, {ReasonMount, rootop.QuotaReasonMount},
	} {
		if p[0] != p[1] {
			t.Errorf("%q côté panneau, %q côté root", p[0], p[1])
		}
	}
}

// La sortie réelle de « w3panel-root quota status » est lue sans perte.
func TestParseRootopOutput(t *testing.T) {
	h := &rootop.Host{
		FSRoot: t.TempDir(),
		Capture: func(program string, args []string) ([]byte, int, error) {
			if args[0] == "-c" { // systemd-detect-virt
				return nil, 1, nil
			}
			return []byte("/ /dev/sda1 xfs rw\n"), 0, nil
		},
		Combined: func(string, []string) ([]byte, int, error) { return nil, 0, nil },
	}
	var out bytes.Buffer
	if code, err := h.Quota([]string{"status"}, &out, &bytes.Buffer{}); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	s := Parse(out.String())
	want := Status{State: StateUnsupported, Reason: ReasonFSType, Target: "/", Source: "/dev/sda1", FSType: "xfs"}
	if s != want {
		t.Fatalf("%+v", s)
	}
	if s.Supported() || s.Active() {
		t.Fatal("xfs pris en charge")
	}
}

func TestEnableReadsStatusAfter(t *testing.T) {
	f := &system.Fake{Responses: map[string]system.FakeResponse{
		system.QuotaStatus().Name: {Result: system.Result{Stdout: []byte("state=active\ntarget=/\nfstab=yes\nmounted=yes\non=yes\n")}},
	}}
	s, err := Enable(context.Background(), f)
	if err != nil || !s.Active() || !s.On {
		t.Fatalf("%+v, %v", s, err)
	}
	if got := f.Names(); !slices.Equal(got, []string{system.QuotaEnable().Name, system.QuotaStatus().Name}) {
		t.Fatalf("commandes %q", got)
	}
	c := f.Snapshot()[0]
	if c.Program != system.ProgRoot || c.As != system.AsRoot || !slices.Equal(c.Args, []string{"quota", "enable"}) || c.Timeout != system.QuotaTimeout {
		t.Fatalf("commande %+v", c)
	}
}

func TestDisableError(t *testing.T) {
	boom := errors.New("quotaoff : code 1")
	f := &system.Fake{Responses: map[string]system.FakeResponse{system.QuotaDisable().Name: {Err: boom}}}
	if _, err := Disable(context.Background(), f); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if len(f.Names()) != 1 {
		t.Fatalf("état relu après un échec : %q", f.Names())
	}
}
