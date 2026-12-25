package main

// Objects that ChemDraw and Reactio Draw can both edit. A drawing copied for Word or PowerPoint is an object of ChemDraw's
// class with the drawing in it twice: as ChemDraw keeps it (CONTENTS, binary CDX) and as Reactio Draw does (RDData).
//   a double-click opens it in ChemDraw where that is installed, and in Reactio Draw where it is not (followChemDraw);
//   Edit drawing on the Reactio Draw tab opens it in Reactio Draw in both cases, ChemDraw's own objects too (lendChemDraw).
// ChemDraw writes only CONTENTS and leaves the other streams as they are: RDSum says for which CONTENTS RDData was written,
// so the copy saved last counts (kdOf in index.html does the same).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func init() { srv.class = CLSID_RD }

var CLSID_CD = windows.GUID{Data1: 0x41ba6d21, Data2: 0xa02e, Data3: 0x11ce, Data4: [8]byte{0x8f, 0xd9, 0x00, 0x20, 0xaf, 0xd1, 0xf2, 0x0c}}

const (
	cdProgID   = "ChemDraw.Document.6.0"
	cdUserType = "CS ChemDraw Drawing"
	cdFormat   = "ChemDraw Interchange Format"
	cdFlag     = "-chemdraw"         // this process serves an object of ChemDraw's class
	cdLendFlag = "-edit-chemdraw"    // the tab's Edit drawing: the next such object opened comes here, wherever ChemDraw is
	cdPassFlag = "-pass-to-chemdraw" // started by Windows for such an object that is still in memory: ChemDraw gets it
)

// the name and the clipboard format an object of a class has in its storage
func classNames(c windows.GUID) (name, format string) {
	if c == CLSID_CD {
		return cdUserType, cdFormat
	}
	return userType, userType
}

func cdxSum(b []byte) string {
	h := fnv.New32a()
	h.Write(b)
	return fmt.Sprintf("%d-%x", len(b), h.Sum32())
}

var wroteByCD = regexp.MustCompile(`ChemDraw \d`)

// ownCopyCounts: RDData is of the drawing CONTENTS has (no CONTENTS, or an object ChemDraw does not open: nothing is newer)
func ownCopyCounts(class windows.GUID, kd, cdx, sum []byte) bool {
	if len(kd) == 0 {
		return false
	}
	if len(cdx) == 0 || class == CLSID_RD {
		return true
	}
	if len(sum) > 0 {
		return string(sum) == cdxSum(cdx)
	}
	return !wroteByCD.Match(cdx[:min(len(cdx), 400)])
}

// kdForPage: the drawing as the page takes it: Reactio Draw's own copy, or ChemDraw's to be read
func kdForPage() string {
	if len(srv.kd) == 0 && len(srv.cdx) > 0 {
		j, _ := json.Marshal(map[string]interface{}{"rd": 1, "cdx": base64.StdEncoding.EncodeToString(srv.cdx)})
		return string(j)
	}
	return string(srv.kd)
}

// ---------- which program a double-click opens ----------

func cdKey(root registry.Key, access uint32) string {
	k, err := registry.OpenKey(root, classPath(CLSID_CD)+`\LocalServer32`, registry.QUERY_VALUE|access)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("")
	return v
}

// the program in a LocalServer32 value: quoted, or up to .exe
func serverExe(v string) string {
	if strings.HasPrefix(v, `"`) {
		v, _, _ = strings.Cut(v[1:], `"`)
		return v
	}
	if i := strings.Index(strings.ToLower(v), ".exe"); i >= 0 {
		return v[:i+4]
	}
	return v
}

// what is registered for ChemDraw's objects, other than this program
func chemDrawServers() []string {
	vals := []string{cdKey(registry.LOCAL_MACHINE, registry.WOW64_64KEY), cdKey(registry.LOCAL_MACHINE, registry.WOW64_32KEY)}
	if u := cdKey(registry.CURRENT_USER, 0); !ourServer(u) {
		vals = append(vals, u)
	}
	return vals
}

// ChemDraw is registered for its objects and its program is there (an uninstalled one may leave the entry)
func chemDrawInstalled() bool {
	for _, v := range chemDrawServers() {
		if p := serverExe(v); p != "" {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return true
			}
		}
	}
	return false
}

func ourServer(v string) bool { return strings.HasSuffix(v, `" `+cdFlag) }

// the keys this program makes under ChemDraw's names have this value: only those are written again or taken away
const ownMark = "ReactioDraw"

const userClasses = `Software\Classes\`

func marked(path string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, userClasses+path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(ownMark)
	return err == nil
}

// nothing in it: no values, no keys (or no such key)
func emptyKey(path string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, userClasses+path, registry.READ)
	if err != nil {
		return err == registry.ErrNotExist
	}
	defer k.Close()
	i, err := k.Stat()
	return err == nil && i.SubKeyCount == 0 && i.ValueCount == 0
}

// claimKey makes a key of that name; false when another program has it
func claimKey(path, value string) bool {
	return (marked(path) || emptyKey(path)) && setKey(path, map[string]string{"": value, ownMark: "1"})
}

// dropKey takes away a key of ours with the parts in it that we wrote. What another program has put there stays; keep: the
// whole key is another program's by now, and only the mark goes
func dropKey(path string, keep bool, parts ...string) {
	if !marked(path) {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, userClasses+path, registry.ALL_ACCESS)
	if err != nil {
		return
	}
	k.DeleteValue(ownMark)
	if !keep {
		k.DeleteValue("")
		for _, p := range parts {
			deleteTree(userClasses + path + `\` + p)
		}
	}
	k.Close()
	if emptyKey(path) {
		registry.DeleteKey(registry.CURRENT_USER, userClasses+path)
	}
}

var (
	cdKeyName = `CLSID\` + strings.ToUpper(CLSID_CD.String())
	cdParts   = []string{"LocalServer32", "InprocHandler32", "ProgID", "VersionIndependentProgID", "DefaultIcon", "AuxUserType", "MiscStatus", "Verb", "DataFormats"}
	cdProgIDs = []string{cdProgID, "ChemDraw.Document", "ChemDraw_x64.Document.6.0", "ChemDraw_x64.Document"}
)

// followChemDraw, at every start: with ChemDraw installed its objects are left to it; without it they open here, unless
// another program has taken them
func followChemDraw(exe string) {
	if lendingNow() {
		return // Edit drawing is opening an object in this moment: the next start does this
	}
	dropTreatAs()
	have, want := cdKey(registry.CURRENT_USER, 0), `"`+exe+`" `+cdFlag
	if chemDrawInstalled() {
		if ourServer(have) {
			dropChemDraw()
			logf("ChemDraw is installed: its objects open there again")
		}
		return
	}
	if strings.EqualFold(have, want) || have != "" && !ourServer(have) {
		return
	}
	if !claimKey(cdKeyName, cdUserType) {
		logf("ChemDraw's objects are another program's here")
		return
	}
	ok := true
	set := func(path, value string) { ok = setKey(path, map[string]string{"": value}) && ok }
	for _, x := range [][2]string{
		{`LocalServer32`, want},
		{`InprocHandler32`, "ole32.dll"},
		{`ProgID`, cdProgID},
		{`VersionIndependentProgID`, "ChemDraw.Document"},
		{`DefaultIcon`, exe + ",0"},
		{`AuxUserType\2`, cdUserType},
		{`AuxUserType\3`, appName},
		{`MiscStatus`, "0"},
		{`Verb\0`, "&Edit,0,2"},
		{`Verb\1`, "&Open,0,2"},
		{`DataFormats\GetSet\0`, "14,1,64,1"},
		{`DataFormats\GetSet\1`, "8,1,1,1"},
	} {
		set(cdKeyName+`\`+x[0], x[1])
	}
	for _, p := range cdProgIDs {
		if claimKey(p, cdUserType) {
			set(p+`\CLSID`, strings.ToUpper(CLSID_CD.String()))
		}
	}
	if !ok {
		dropChemDraw()
		return
	}
	logf("no ChemDraw here: its objects open in %s", appName)
}

// dropChemDraw takes away what followChemDraw wrote, and nothing else
func dropChemDraw() {
	have := cdKey(registry.CURRENT_USER, 0)
	keep := have != "" && !ourServer(have) // a ChemDraw installed over our keys
	dropKey(cdKeyName, keep, cdParts...)
	for _, p := range cdProgIDs {
		dropKey(p, keep, "CLSID")
	}
}

// ---------- Edit drawing on an object of ChemDraw's class ----------

var (
	pCreateEventW        = kernel32.NewProc("CreateEventW")
	pOpenEventW          = kernel32.NewProc("OpenEventW")
	pSetEvent            = kernel32.NewProc("SetEvent")
	pWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")
)

// lendChemDraw, run by the tab's macro, which then opens the object: a second process of this program takes the objects of
// ChemDraw's class until that one is opened, or a few seconds have gone. True once that process is ready.
//
//	ChemDraw is not running: the process offers itself for ChemDraw's class (CoRegisterClassObject); Windows takes a running
//	server before it starts the registered one.
//	ChemDraw is running: it is a running server too, and the first. The process then offers a class of its own as well, and
//	TreatAs, OLE's way to open objects of one class with another program, points to it for that moment: a key in the
//	user's part of the registry, taken away again when the object opens (it would not outlast the session either).
//	Word and PowerPoint remember that other class for the object as long as the file is open, and ask for it on the next
//	double-click: Windows then starts this program with cdPassFlag, which makes the object in ChemDraw and hands it on.
//
// One at a time: a second request (from PowerPoint, while Word's is on its way) waits until the first object is open. Windows
// does not say which object is asked for: another one of ChemDraw's opened in that moment comes here too, or is refused.
func lendChemDraw(exe string) bool {
	for end := time.Now().Add(lendTime + 8*time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if lendingNow() {
			continue
		}
		if ok, taken := lendOnce(exe); !taken {
			return ok
		}
	}
	return false
}

const (
	lendTime  = 12 * time.Second
	lendTaken = 3 // exit code: another process was first
)

func lendOnce(exe string) (ok, taken bool) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return false, false
	}
	name := `Local\ReactioDrawLend-` + hex.EncodeToString(id)
	ev, isNew := newEvent(name)
	if !isNew {
		return false, false
	}
	defer closeHandle(ev)
	cmd := exec.Command(exe, cdFlag, "-Embedding", "-ready="+name)
	if err := cmd.Start(); err != nil {
		logf("edit drawing: %v", err)
		return false, false
	}
	pAllowSetForegroundWindow.Call(uintptr(cmd.Process.Pid))
	died := make(chan int, 1)
	go func() { cmd.Wait(); died <- cmd.ProcessState.ExitCode() }()
	for i := 0; i < 100; i++ {
		if r, _, _ := pWaitForSingleObject.Call(ev, 100); r == 0 {
			return true, false
		}
		select {
		case code := <-died:
			return false, code == lendTaken
		default:
		}
	}
	return false, false
}

// an event of that name, and whether it was made by this call
func newEvent(name string) (h uintptr, isNew bool) {
	h, _, err := pCreateEventW.Call(0, 1, 0, uintptr(unsafe.Pointer(u16(name))))
	if h != 0 && err == windows.ERROR_ALREADY_EXISTS {
		closeHandle(h)
		return 0, false
	}
	return h, h != 0
}

func closeHandle(h uintptr) {
	if h != 0 {
		windows.CloseHandle(windows.Handle(h))
	}
}

// there as long as a process waits for its object, however that process ends
const lendingName = `Local\ReactioDrawLending`

func lendingNow() bool {
	h, _, _ := pOpenEventW.Call(windows.SYNCHRONIZE, 0, uintptr(unsafe.Pointer(u16(lendingName))))
	closeHandle(h)
	return h != 0
}

// the other process. Word may come more than once: first only to ask what the object can give (ChemDraw's registration does
// not say), then to open it. So the class stays offered until the object is opened (DoVerb); an object given back before
// that does not end the process.
var lend struct {
	on      bool
	ready   uintptr // the event that tells the button this process is ready
	turn    uintptr // the event lendingName
	treatAs bool
	cookie  uint32
}

var CLSID_LEND = windows.GUID{Data1: 0x4eb0a79c, Data2: 0x7450, Data3: 0x45b0, Data4: [8]byte{0xb2, 0xd2, 0x86, 0x45, 0xa5, 0x24, 0xb3, 0x5a}}

func lent() bool { return lend.on }

var lendEvent = regexp.MustCompile(`^Local\\ReactioDrawLend-[0-9a-f]{32}$`)

// lendAsked, before anything is registered: started by the button (with the event it waits for), and the only one
func lendAsked() bool {
	for _, a := range os.Args[1:] {
		name, ok := strings.CutPrefix(a, "-ready=")
		if !ok {
			continue
		}
		if lendEvent.MatchString(name) {
			lend.ready, _, _ = pOpenEventW.Call(0x0002, 0, uintptr(unsafe.Pointer(u16(name)))) // EVENT_MODIFY_STATE
		}
		if lend.ready == 0 {
			logf("edit drawing: nobody waits for this process")
			os.Exit(1)
		}
		if lend.turn, lend.on = newEvent(lendingName); !lend.on {
			os.Exit(lendTaken)
		}
	}
	return lent()
}

// a program registered for ChemDraw's objects is running
func chemDrawRunning() bool {
	names := map[string]bool{}
	for _, v := range chemDrawServers() {
		names[strings.ToLower(filepath.Base(serverExe(v)))] = true
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if names[strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))] {
			return true
		}
	}
	return false
}

var pRegCreateKeyExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

func classPath(c windows.GUID) string { return `Software\Classes\CLSID\` + strings.ToUpper(c.String()) }

// a key of the user's that is kept in memory only (REG_OPTION_VOLATILE): gone when the user signs out
func volatileKey(path, value string) bool {
	var h uintptr
	r, _, _ := pRegCreateKeyExW.Call(uintptr(registry.CURRENT_USER), uintptr(unsafe.Pointer(u16(path))), 0, 0, 1, registry.WRITE, 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		logf("registry %s: error %d", path, r)
		return false
	}
	k := registry.Key(h)
	defer k.Close()
	return value == "" || k.SetStringValue("", value) == nil
}

func treatAs() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, classPath(CLSID_CD)+`\TreatAs`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("")
	return v
}

// TreatAs counts only when the class it points to is known: that one gets a key too, with the program that passes such
// objects on to ChemDraw. False when it could not be set, or another program has set one
func setTreatAs() bool {
	if v := treatAs(); v != "" && !strings.EqualFold(v, CLSID_LEND.String()) {
		logf("ChemDraw's objects are lent to another program: %s", v)
		return false
	}
	exe, _ := os.Executable()
	// the key all classes are in: were it made here in passing, it would be in memory only, and closed to lasting entries
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\CLSID`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	if volatileKey(classPath(CLSID_LEND), cdUserType) &&
		volatileKey(classPath(CLSID_LEND)+`\InprocHandler32`, "ole32.dll") &&
		volatileKey(classPath(CLSID_LEND)+`\LocalServer32`, `"`+exe+`" `+cdPassFlag) &&
		volatileKey(classPath(CLSID_CD), "") &&
		volatileKey(classPath(CLSID_CD)+`\TreatAs`, strings.ToUpper(CLSID_LEND.String())) {
		return true
	}
	dropTreatAs()
	return false
}

// dropLend, when the program is unregistered: nothing of the button's stays, also after a process ended by force
func dropLend() {
	dropTreatAs()
	deleteTree(classPath(CLSID_LEND))
}

// dropTreatAs takes the pointer away (also one left by a process that was ended by force: at every start), and ChemDraw's key
// when nothing else is in it
func dropTreatAs() {
	if !strings.EqualFold(treatAs(), CLSID_LEND.String()) {
		return
	}
	registry.DeleteKey(registry.CURRENT_USER, classPath(CLSID_CD)+`\TreatAs`)
	if emptyKey(cdKeyName) {
		registry.DeleteKey(registry.CURRENT_USER, classPath(CLSID_CD))
	}
}

func passing() bool { return hasArg(cdPassFlag) }

// the object is made in ChemDraw; Word talks to ChemDraw directly from then on, and this process ends
func passToChemDraw(riid, ppv uintptr) uintptr {
	defer time.AfterFunc(2*time.Second, func() { srvDispatch(srvQuit) })
	for i := 0; lendingNow(); i++ { // the other program is opening an object with the button
		if i == 30 {
			return E_FAIL
		}
		time.Sleep(100 * time.Millisecond)
	}
	// left by a process ended by force: ChemDraw's class would lead back here
	dropTreatAs()
	r, _, _ := pCoCreateInstance.Call(uintptr(unsafe.Pointer(&CLSID_CD)), 0, 4, riid, ppv) // CLSCTX_LOCAL_SERVER
	logf("passed on to ChemDraw: %#x", uint32(r))
	return r
}

// newObject: this process serves one object. While it is lent, a second one may be asked for: it gets one only after the
// first was given back, or both would be the same
func newObject() bool {
	if srv.created {
		logf("a second object: refused")
		return false
	}
	srv.created = true
	return true
}

const CLASS_E_CLASSNOTAVAILABLE = 0x80040111

// the object is being opened: the next one of this class is ChemDraw's again
func lendDone() {
	if !lent() {
		return
	}
	lend.on = false
	if lend.treatAs {
		dropTreatAs()
	}
	for _, c := range []*uint32{&lend.cookie, &srv.cookie} {
		if *c != 0 {
			pCoRevokeClassObject.Call(uintptr(*c))
			*c = 0
		}
	}
	closeHandle(lend.ready)
	closeHandle(lend.turn)
}

// say that it is ready, and do not wait long for the object. registered: Windows has taken both classes
func lendReady(registered bool) {
	if !lent() {
		return
	}
	lend.treatAs = registered && chemDrawRunning()
	if !registered || lend.treatAs && !setTreatAs() {
		lend.treatAs = false
		lendDone()
		quitUnused()
		return
	}
	pSetEvent.Call(lend.ready)
	time.AfterFunc(lendTime, func() {
		srvDispatch(func() {
			if lent() {
				lendDone()
				quitUnused()
			}
		})
	})
}

// nobody has an object of this process, and none is open: done
func quitUnused() {
	if srv.refs == 0 && !srv.shown && !srv.closing {
		logf("no object came")
		srv.closing = true
		srvQuit()
	}
}
