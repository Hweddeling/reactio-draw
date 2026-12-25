package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// the user's and the computer's part of the registry, for this process only: two empty keys
func emptyRegistry(t *testing.T) {
	t.Helper()
	over := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegOverridePredefKey")
	root := fmt.Sprintf(`Software\ReactioDrawTest-%d`, os.Getpid())
	var keys []registry.Key
	for _, n := range []string{"user", "computer"} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, root+`\`+n, registry.ALL_ACCESS)
		if err != nil {
			t.Skip("no registry: ", err)
		}
		k.SetStringValue("", n)
		keys = append(keys, k)
	}
	set := func(user, computer registry.Key) bool {
		ok := true
		for _, x := range [][2]registry.Key{{registry.CURRENT_USER, user}, {registry.LOCAL_MACHINE, computer}} {
			r, _, _ := over.Call(uintptr(int64(int32(uint32(x[0])))), uintptr(x[1])) // the predefined handles are sign-extended
			ok = ok && r == 0
		}
		return ok
	}
	t.Cleanup(func() {
		back := set(0, 0)
		for _, k := range keys {
			k.Close()
		}
		if !back {
			t.Error("the registry stays redirected")
			return
		}
		deleteTree(root)
	})
	if !set(keys[0], keys[1]) || valueAt(registry.CURRENT_USER, "") != "user" || valueAt(registry.LOCAL_MACHINE, "") != "computer" {
		t.Fatal("the registry could not be redirected") // nothing is written to the real one
	}
}

func valueAt(root registry.Key, path string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "(none)"
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("")
	return v
}

func putValue(t *testing.T, root registry.Key, path, v string) {
	t.Helper()
	k, _, err := registry.CreateKey(root, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	k.SetStringValue("", v)
	k.Close()
}

// who opens ChemDraw's objects: ChemDraw where it is installed, this program where it is not
func TestFollowChemDraw(t *testing.T) {
	emptyRegistry(t)
	exe, _ := os.Executable()
	server, prog := classPath(CLSID_CD)+`\LocalServer32`, `Software\Classes\ChemDraw.Document.6.0\CLSID`
	mine := `"C:\Program Files\RD\ReactioDraw.exe" -chemdraw`
	is := func(what, want string) {
		t.Helper()
		if got := valueAt(registry.CURRENT_USER, server); got != want {
			t.Fatalf("%s: %q, not %q", what, got, want)
		}
	}
	followChemDraw(`C:\Program Files\RD\ReactioDraw.exe`)
	is("no ChemDraw", mine)
	if v := valueAt(registry.CURRENT_USER, prog); !strings.EqualFold(v, CLSID_CD.String()) {
		t.Fatal("ProgID:", v)
	}
	// uninstalled, its entry left behind
	putValue(t, registry.LOCAL_MACHINE, server, `C:\No such folder\ChemDraw.exe`)
	followChemDraw(`C:\Program Files\RD\ReactioDraw.exe`)
	is("ChemDraw's program is gone", mine)
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	is("this program has moved", `"D:\RD\ReactioDraw.exe" -chemdraw`)
	// installed later: any program that exists stands for it
	putValue(t, registry.LOCAL_MACHINE, server, exe)
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	is("ChemDraw is installed", "(none)")
	if v := valueAt(registry.CURRENT_USER, prog); v != "(none)" {
		t.Fatal("ProgID left:", v)
	}
	// an entry of another program in the user's part is not touched
	putValue(t, registry.CURRENT_USER, server, `C:\Other\ChemDraw.exe`)
	registry.DeleteKey(registry.LOCAL_MACHINE, server)
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	dropChemDraw()
	is("another program's entry", `C:\Other\ChemDraw.exe`)
}

// the pointer for one opening leaves nothing with ChemDraw's class, and takes nothing else away
func TestTreatAs(t *testing.T) {
	emptyRegistry(t)
	cd, server := classPath(CLSID_CD), classPath(CLSID_CD)+`\LocalServer32`
	for _, there := range []bool{false, true} {
		if there {
			followChemDraw(`D:\RD\ReactioDraw.exe`)
		}
		setTreatAs()
		if v := valueAt(registry.CURRENT_USER, cd+`\TreatAs`); !strings.EqualFold(v, CLSID_LEND.String()) {
			t.Fatal("TreatAs:", v)
		}
		if v := valueAt(registry.CURRENT_USER, classPath(CLSID_LEND)+`\LocalServer32`); !strings.HasSuffix(v, `" `+cdPassFlag) {
			t.Fatal("no program for objects still in memory:", v)
		}
		dropTreatAs()
		if v := valueAt(registry.CURRENT_USER, cd+`\TreatAs`); v != "(none)" {
			t.Fatal("TreatAs is still there:", v)
		}
		if v := valueAt(registry.CURRENT_USER, server); there != ourServer(v) {
			t.Fatalf("the program for ChemDraw's objects: %q", v)
		}
		if v := valueAt(registry.CURRENT_USER, cd); !there && v != "(none)" {
			t.Fatal("ChemDraw's key is left in the user's part")
		}
	}
	// a pointer of another program's stays
	putValue(t, registry.CURRENT_USER, cd+`\TreatAs`, `{00000000-0000-0000-0000-000000000001}`)
	dropTreatAs()
	if v := valueAt(registry.CURRENT_USER, cd+`\TreatAs`); v == "(none)" {
		t.Fatal("another program's TreatAs was taken away")
	}
}

func TestOwnCopyCounts(t *testing.T) {
	kd, cdx := []byte(`{"rd":1}`), []byte("VjCD0100 a drawing")
	for _, c := range []struct {
		what         string
		kd, cdx, sum string
		want         bool
	}{
		{"no copy of ours", "", string(cdx), "", false},
		{"nothing of ChemDraw's", string(kd), "", "", true},
		{"both written together", string(kd), string(cdx), cdxSum(cdx), true},
		{"ChemDraw saved later", string(kd), string(cdx) + "!", cdxSum(cdx), false},
		{"without a sum, ChemDraw's name in it", string(kd), "VjCD0100 ChemDraw 26.1", "", false},
		{"without a sum, from this program", string(kd), string(cdx), "", true},
	} {
		if got := ownCopyCounts([]byte(c.kd), []byte(c.cdx), []byte(c.sum)); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}
