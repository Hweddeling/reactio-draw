package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"unsafe"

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

// keys of other programs under ChemDraw's names: neither written over nor taken away
func TestOtherProgramsKeys(t *testing.T) {
	emptyRegistry(t)
	cd, prog := classPath(CLSID_CD), `Software\Classes\ChemDraw.Document`
	is := func(what, path, want string) {
		t.Helper()
		if got := valueAt(registry.CURRENT_USER, path); got != want {
			t.Fatalf("%s: %q, not %q", what, got, want)
		}
	}
	// the class is there without a program of its own
	putValue(t, registry.CURRENT_USER, cd, "Another viewer")
	putValue(t, registry.CURRENT_USER, cd+`\InprocServer32`, `C:\Other\viewer.dll`)
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	is("the other's class", cd, "Another viewer")
	is("no program added to it", cd+`\LocalServer32`, "(none)")
	is("no names either", prog, "(none)")
	deleteTree(cd)
	// one of the names is there, and something is put into our key later
	putValue(t, registry.CURRENT_USER, prog, "Another drawing")
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	is("the other's name", prog, "Another drawing")
	is("ours beside it", `Software\Classes\ChemDraw_x64.Document\CLSID`, strings.ToUpper(CLSID_CD.String()))
	putValue(t, registry.CURRENT_USER, cd+`\Another`, "part")
	dropChemDraw()
	is("the other's name, after ours went", prog, "Another drawing")
	is("our program is gone", cd+`\LocalServer32`, "(none)")
	is("our names are gone", `Software\Classes\ChemDraw_x64.Document`, "(none)")
	is("the other's part stays", cd+`\Another`, "part")
	deleteTree(cd)
	// a ChemDraw installed for this user, over our keys
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	putValue(t, registry.CURRENT_USER, cd+`\LocalServer32`, `C:\Other\ChemDraw.exe`)
	dropChemDraw()
	is("ChemDraw over ours", cd+`\LocalServer32`, `C:\Other\ChemDraw.exe`)
	is("its name", `Software\Classes\ChemDraw.Document.6.0\CLSID`, strings.ToUpper(CLSID_CD.String()))
}

// while one process waits for its object, no other takes its place, and an ordinary start leaves the pointer alone
func TestOneLendsAtATime(t *testing.T) {
	emptyRegistry(t)
	turn, first := newEvent(lendingName)
	if !first {
		t.Skip("an object is being opened on this computer")
	}
	if !lendingNow() {
		t.Fatal("not seen by others")
	}
	if _, second := newEvent(lendingName); second {
		t.Fatal("two at a time")
	}
	setTreatAs()
	followChemDraw(`D:\RD\ReactioDraw.exe`)
	if treatAs() == "" {
		t.Fatal("an ordinary start took the pointer away")
	}
	closeHandle(turn)
	if lendingNow() {
		t.Fatal("still there after its process has gone")
	}
	dropLend()
	for _, p := range []string{classPath(CLSID_CD), classPath(CLSID_LEND)} {
		if v := valueAt(registry.CURRENT_USER, p); v != "(none)" {
			t.Fatal("left behind:", p)
		}
	}
	for name, want := range map[string]bool{
		`Local\ReactioDrawLend-0123456789abcdef0123456789abcdef`:  true,
		`Local\ReactioDrawLend-1234`:                              false,
		`Local\ReactioDrawLend-0123456789abcdef0123456789abcdef0`: false,
		`Global\Other`: false,
	} {
		if lendEvent.MatchString(name) != want {
			t.Error("event name:", name)
		}
	}
}

// the objects asked for while the button waits: one at a time
func TestOneObjectAtATime(t *testing.T) {
	was := srv
	defer func() { srv = was }()
	srv.created = false
	if !newObject() || newObject() {
		t.Fatal("two objects would be the same")
	}
	srv.created = false // given back
	if !newObject() {
		t.Fatal("the next one does not come")
	}
}

// what an object's storage has after a change: never a copy or a picture of an older version
func TestNothingOldInTheObject(t *testing.T) {
	was := srv
	defer func() { srv = was }()
	pOleInitialize.Call(0)
	var stg uintptr
	hr, _, _ := ole32.NewProc("StgCreateDocfile").Call(0, 0x04001012, 0, uintptr(unsafe.Pointer(&stg))) // a file of Windows' own, gone with the last hold on it
	if failed(hr) {
		t.Skipf("no storage: %x", hr)
	}
	defer release(stg)
	check := func(what string, want bool) {
		t.Helper()
		if !writeNative(stg, false) {
			t.Fatal(what, "not written")
		}
		for _, n := range []string{"CONTENTS", "RDSum", "RDPicture", "RDEmf"} {
			if got := len(readStream(stg, n)) > 0; got != want {
				t.Errorf("%s: %s there: %v", what, n, got)
			}
		}
		if !ownCopyCounts(CLSID_CD, readStream(stg, "RDData"), readStream(stg, "CONTENTS"), readStream(stg, "RDSum")) {
			t.Error(what, "Reactio Draw's copy does not count")
		}
	}
	srv.class = CLSID_CD
	srv.kd, srv.cdx, srv.png, srv.emf = []byte(`{"rd":1}`), []byte("VjCD0100 ChemDraw 26.1"), []byte("png"), []byte("emf")
	check("a drawing", true)
	srv.kd, srv.cdx, srv.png, srv.emf = []byte(`{"rd":2}`), nil, nil, nil
	check("one without ChemDraw's copy and pictures", false)
}

// the pointer for one opening leaves nothing with ChemDraw's class, and takes nothing else away
func TestTreatAs(t *testing.T) {
	emptyRegistry(t)
	cd, server := classPath(CLSID_CD), classPath(CLSID_CD)+`\LocalServer32`
	for _, there := range []bool{false, true} {
		if there {
			followChemDraw(`D:\RD\ReactioDraw.exe`)
		}
		if !setTreatAs() {
			t.Fatal("no pointer")
		}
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
	// a pointer of another program's stays, and is not written over
	other := `{00000000-0000-0000-0000-000000000001}`
	putValue(t, registry.CURRENT_USER, cd+`\TreatAs`, other)
	if setTreatAs() {
		t.Fatal("taken from another program")
	}
	dropTreatAs()
	if v := valueAt(registry.CURRENT_USER, cd+`\TreatAs`); v != other {
		t.Fatal("another program's TreatAs is now", v)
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
		if got := ownCopyCounts(CLSID_CD, []byte(c.kd), []byte(c.cdx), []byte(c.sum)); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
	if !ownCopyCounts(CLSID_RD, kd, []byte("VjCD0100 ChemDraw 26.1"), nil) {
		t.Error("an object of Reactio Draw's class: ChemDraw does not open it, its own copy counts")
	}
}
