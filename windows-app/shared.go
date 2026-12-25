package main

// Objects that ChemDraw and Reactio Draw can both edit. A drawing copied for Word or PowerPoint is an object of ChemDraw's
// class with the drawing in it twice: as ChemDraw keeps it (CONTENTS, binary CDX) and as Reactio Draw does (RDData).
//   a double-click opens it in ChemDraw where that is installed, and in Reactio Draw where it is not (followChemDraw);
//   Edit drawing on the Reactio Draw tab opens it in Reactio Draw in both cases, ChemDraw's own objects too (lendChemDraw).
// ChemDraw writes only CONTENTS and leaves the other streams as they are: RDSum says for which CONTENTS RDData was written,
// so the copy saved last counts (kdOf in index.html does the same).

import (
	"encoding/base64"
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

// ownCopyCounts: RDData is of the drawing CONTENTS has (no CONTENTS: there is nothing newer)
func ownCopyCounts(kd, cdx, sum []byte) bool {
	if len(kd) == 0 {
		return false
	}
	if len(cdx) == 0 {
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

// followChemDraw, at every start: with ChemDraw installed its objects are left to it; without it they open here
func followChemDraw(exe string) {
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
	c := `CLSID\` + strings.ToUpper(CLSID_CD.String())
	setKey(c, map[string]string{"": cdUserType})
	setKey(c+`\LocalServer32`, map[string]string{"": want})
	setKey(c+`\InprocHandler32`, map[string]string{"": "ole32.dll"})
	setKey(c+`\ProgID`, map[string]string{"": cdProgID})
	setKey(c+`\VersionIndependentProgID`, map[string]string{"": "ChemDraw.Document"})
	setKey(c+`\DefaultIcon`, map[string]string{"": exe + ",0"})
	setKey(c+`\AuxUserType\2`, map[string]string{"": cdUserType})
	setKey(c+`\AuxUserType\3`, map[string]string{"": appName})
	setKey(c+`\MiscStatus`, map[string]string{"": "0"})
	setKey(c+`\Verb\0`, map[string]string{"": "&Edit,0,2"})
	setKey(c+`\Verb\1`, map[string]string{"": "&Open,0,2"})
	setKey(c+`\DataFormats\GetSet\0`, map[string]string{"": "14,1,64,1"})
	setKey(c+`\DataFormats\GetSet\1`, map[string]string{"": "8,1,1,1"})
	for _, p := range cdProgIDs {
		setKey(p, map[string]string{"": cdUserType})
		setKey(p+`\CLSID`, map[string]string{"": strings.ToUpper(CLSID_CD.String())})
	}
	logf("no ChemDraw here: its objects open in %s", appName)
}

var cdProgIDs = []string{cdProgID, "ChemDraw.Document", "ChemDraw_x64.Document.6.0", "ChemDraw_x64.Document"}

// dropChemDraw takes away what followChemDraw wrote, and nothing else
func dropChemDraw() {
	if !ourServer(cdKey(registry.CURRENT_USER, 0)) {
		return
	}
	for _, p := range append([]string{`CLSID\` + strings.ToUpper(CLSID_CD.String())}, cdProgIDs...) {
		deleteTree(`Software\Classes\` + p)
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
func lendChemDraw(exe string) bool {
	name := fmt.Sprintf(`Local\ReactioDrawLend-%d`, os.Getpid())
	ev, _, _ := pCreateEventW.Call(0, 1, 0, uintptr(unsafe.Pointer(u16(name))))
	if ev == 0 {
		return false
	}
	defer windows.CloseHandle(windows.Handle(ev))
	cmd := exec.Command(exe, cdFlag, "-Embedding", "-ready="+name)
	if err := cmd.Start(); err != nil {
		logf("edit drawing: %v", err)
		return false
	}
	pAllowSetForegroundWindow.Call(uintptr(cmd.Process.Pid))
	died := make(chan bool, 1)
	go func() { cmd.Wait(); died <- true }()
	for i := 0; i < 100; i++ {
		if r, _, _ := pWaitForSingleObject.Call(ev, 100); r == 0 {
			return true
		}
		select {
		case <-died:
			return false
		default:
		}
	}
	return false
}

// the other process. Word may come more than once: first only to ask what the object can give (ChemDraw's registration does
// not say), then to open it. So the class stays offered until the object is opened (DoVerb); an object given back before
// that does not end the process.
var lend struct {
	event   string
	treatAs bool
	cookie  uint32
}

var CLSID_LEND = windows.GUID{Data1: 0x4eb0a79c, Data2: 0x7450, Data3: 0x45b0, Data4: [8]byte{0xb2, 0xd2, 0x86, 0x45, 0xa5, 0x24, 0xb3, 0x5a}}

func lent() bool { return lend.event != "" }

func lendAsked() bool {
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, `-ready=Local\ReactioDrawLend-`) {
			lend.event = a[len("-ready="):]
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
func volatileKey(path, value string) {
	var h uintptr
	r, _, _ := pRegCreateKeyExW.Call(uintptr(registry.CURRENT_USER), uintptr(unsafe.Pointer(u16(path))), 0, 0, 1, registry.WRITE, 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		logf("registry %s: error %d", path, r)
		return
	}
	k := registry.Key(h)
	if value != "" {
		k.SetStringValue("", value)
	}
	k.Close()
}

// TreatAs counts only when the class it points to is known: that one gets a key too, with the program that passes such
// objects on to ChemDraw
func setTreatAs() {
	exe, _ := os.Executable()
	// the key all classes are in: were it made here in passing, it would be in memory only, and closed to lasting entries
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\CLSID`, registry.QUERY_VALUE); err == nil {
		k.Close()
	}
	volatileKey(classPath(CLSID_LEND), cdUserType)
	volatileKey(classPath(CLSID_LEND)+`\InprocHandler32`, "ole32.dll")
	volatileKey(classPath(CLSID_LEND)+`\LocalServer32`, `"`+exe+`" `+cdPassFlag)
	volatileKey(classPath(CLSID_CD), "")
	volatileKey(classPath(CLSID_CD)+`\TreatAs`, strings.ToUpper(CLSID_LEND.String()))
}

// dropTreatAs takes the pointer away (also one left by a process that was ended by force: at every start), and ChemDraw's key
// when nothing else is in it
func dropTreatAs() {
	cd := classPath(CLSID_CD)
	k, err := registry.OpenKey(registry.CURRENT_USER, cd+`\TreatAs`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	v, _, _ := k.GetStringValue("")
	k.Close()
	if !strings.EqualFold(v, CLSID_LEND.String()) {
		return
	}
	registry.DeleteKey(registry.CURRENT_USER, cd+`\TreatAs`)
	if k, err := registry.OpenKey(registry.CURRENT_USER, cd, registry.READ); err == nil {
		i, err := k.Stat()
		k.Close()
		if err == nil && i.SubKeyCount == 0 && i.ValueCount == 0 {
			registry.DeleteKey(registry.CURRENT_USER, cd)
		}
	}
}

func passing() bool { return hasArg(cdPassFlag) }

// the object is made in ChemDraw; Word talks to ChemDraw directly from then on, and this process ends
func passToChemDraw(riid, ppv uintptr) uintptr {
	dropTreatAs() // left by a process ended by force: ChemDraw's class would lead back here
	r, _, _ := pCoCreateInstance.Call(uintptr(unsafe.Pointer(&CLSID_CD)), 0, 4, riid, ppv) // CLSCTX_LOCAL_SERVER
	logf("passed on to ChemDraw: %#x", uint32(r))
	time.AfterFunc(2*time.Second, func() { srvDispatch(srvQuit) })
	return r
}

// the object is being opened: the next one of this class is ChemDraw's again
func lendDone() {
	if lent() {
		lend.event = ""
		if lend.treatAs {
			dropTreatAs()
		}
		pCoRevokeClassObject.Call(uintptr(lend.cookie))
		pCoRevokeClassObject.Call(uintptr(srv.cookie))
		srv.cookie = 0
	}
}

// say that it is ready, and do not wait long for the object
func lendReady() {
	if !lent() {
		return
	}
	name := lend.event
	if lend.treatAs = chemDrawRunning(); lend.treatAs {
		setTreatAs()
	}
	if ev, _, _ := pOpenEventW.Call(0x0002, 0, uintptr(unsafe.Pointer(u16(name)))); ev != 0 { // EVENT_MODIFY_STATE
		pSetEvent.Call(ev)
		windows.CloseHandle(windows.Handle(ev))
	}
	time.AfterFunc(12*time.Second, func() {
		srvDispatch(func() {
			if lent() {
				lendDone()
				if srv.refs == 0 {
					quitUnused()
				}
			}
		})
	})
}

// no object came: the class goes back at once
func quitUnused() {
	if !srv.created && !srv.closing {
		logf("no object came")
		srv.closing = true
		srvQuit()
	}
}
