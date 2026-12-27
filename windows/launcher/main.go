// ONX-Installer: installs, starts and manages OBSIDIAN NEXUS on Windows with Docker Desktop.
//
// Double-click the program for a menu, or run it with a command:
//
//	ONX-Installer.exe install [--demo] [--no-build]   install or update, then start
//	ONX-Installer.exe start | stop | status | logs | open | uninstall
//
// It downloads the platform (no git needed), writes .env with random secrets, creates a self-signed
// certificate, picks free ports, builds and starts the Docker Compose stack, waits for the API,
// protects the audit log and opens the console in the browser. Data and secrets are kept on update.
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	version       = "1.0.0"
	defaultBranch = "ccr-24911bf7-8qz64g"
	repoZip       = "https://github.com/lunatic92i/obsidian-nexus/archive/refs/heads/%s.zip"
	dockerURL     = "https://docs.docker.com/desktop/setup/install/windows-install/"
)

// Files that belong to this installation and survive an update.
var preserved = []string{".env", "infrastructure/nginx/certs/onx.crt", "infrastructure/nginx/certs/onx.key",
	"docker-compose.override.yml", "Acces-ONX.txt"}

var (
	in      = bufio.NewReader(os.Stdin)
	home    string // installation folder
	appDir  string // platform files (docker-compose.yml, .env, ...)
	assumeY bool
)

func main() {
	setupConsole()
	home = installHome()
	appDir = filepath.Join(home, "app")

	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		menu()
		return
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	demo := fs.Bool("demo", false, "load the demonstration dataset (records marked DEMO)")
	noBuild := fs.Bool("no-build", false, "use images already built or loaded")
	yes := fs.Bool("yes", false, "answer yes to questions")
	_ = fs.Parse(rest)
	assumeY = *yes
	err := run(cmd, *demo, *noBuild)
	if err != nil {
		fail(err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf(`ONX-Installer %s, OBSIDIAN NEXUS

Sans argument : menu interactif.

  ONX-Installer.exe install [--demo] [--no-build] [--yes]   installer ou mettre à jour, puis démarrer
  ONX-Installer.exe start       démarrer
  ONX-Installer.exe stop        arrêter (données conservées)
  ONX-Installer.exe status      état des services
  ONX-Installer.exe logs        journaux de l'API et du worker
  ONX-Installer.exe open        ouvrir la console dans le navigateur
  ONX-Installer.exe uninstall   tout supprimer, données comprises

Dossier d'installation : %s (variable ONX_HOME pour en choisir un autre)
`, version, installHome())
}

func run(cmd string, demo, noBuild bool) error {
	switch cmd {
	case "install":
		return install(demo, noBuild)
	case "start":
		if err := ready(); err != nil {
			return err
		}
		if err := compose("up", "-d"); err != nil {
			return err
		}
		if err := waitHealthy(); err != nil {
			return err
		}
		summary(false)
		return nil
	case "stop":
		if err := ready(); err != nil {
			return err
		}
		return compose("stop")
	case "status":
		if err := ready(); err != nil {
			return err
		}
		return compose("ps")
	case "logs":
		if err := ready(); err != nil {
			return err
		}
		info("Ctrl+C pour quitter les journaux")
		return compose("logs", "-f", "--tail", "100", "api", "worker")
	case "open":
		u := envValue("ONX_PUBLIC_URL")
		if u == "" {
			return errors.New("ONX n'est pas encore installé")
		}
		openBrowser(u)
		return nil
	case "uninstall":
		return uninstall()
	case "version":
		fmt.Println(version)
		return nil
	default:
		usage()
		return fmt.Errorf("commande inconnue : %s", cmd)
	}
}

// ------------------------------------------------------------------------------------------- menu
func menu() {
	for {
		installed := fileExists(filepath.Join(appDir, ".env"))
		fmt.Printf("\n  OBSIDIAN NEXUS  (installateur %s)\n  Dossier : %s\n\n", version, home)
		if installed {
			fmt.Println("  1  Mettre à jour et démarrer")
		} else {
			fmt.Println("  1  Installer")
		}
		fmt.Println("  2  Démarrer")
		fmt.Println("  3  Arrêter")
		fmt.Println("  4  Ouvrir la console dans le navigateur")
		fmt.Println("  5  État des services")
		fmt.Println("  6  Journaux")
		fmt.Println("  7  Désinstaller (supprime les données)")
		fmt.Println("  0  Quitter")
		choice := ask("\n  Votre choix : ")
		var err error
		switch choice {
		case "1":
			demo := false
			if !installed {
				demo = yesNo("  Charger les données de démonstration (marquées DEMO) ?", false)
			}
			err = install(demo, false)
		case "2":
			err = run("start", false, false)
		case "3":
			err = run("stop", false, false)
		case "4":
			err = run("open", false, false)
		case "5":
			err = run("status", false, false)
		case "6":
			err = run("logs", false, false)
		case "7":
			err = uninstall()
		case "0", "q", "Q", "":
			return
		default:
			fmt.Println("  Choix inconnu.")
			continue
		}
		if err != nil {
			fail(err)
		}
		ask("\n  Appuyez sur Entrée pour revenir au menu...")
	}
}

// ---------------------------------------------------------------------------------------- install
func install(demo, noBuild bool) error {
	step("Vérification de Docker")
	if err := ensureDocker(); err != nil {
		return err
	}
	if err := checkMemory(); err != nil {
		return err
	}

	step("Téléchargement d'OBSIDIAN NEXUS")
	if err := fetchSource(); err != nil {
		return err
	}

	fresh := !fileExists(filepath.Join(appDir, ".env"))
	if fresh {
		step("Création de la configuration avec des secrets aléatoires")
		https, http := freePort(443, 8443, 9443), freePort(80, 8080, 9080)
		if https == 0 || http == 0 {
			return errors.New("aucun port libre trouvé pour la console (essayés : 443, 8443, 9443 et 80, 8080, 9080)")
		}
		if err := writeEnv(demo, http, https); err != nil {
			return err
		}
	} else {
		info("Configuration existante conservée (secrets et données inchangés)")
		if demo && envValue("ONX_LOAD_DEMO_DATA") != "true" {
			warn("--demo ignoré : cette installation a été créée sans données de démonstration")
		}
	}
	if !fileExists(filepath.Join(appDir, "infrastructure/nginx/certs/onx.crt")) {
		step("Création du certificat HTTPS (autosigné)")
		if err := writeCert(); err != nil {
			return err
		}
	}

	step("Réglage du noyau Docker pour OpenSearch (vm.max_map_count)")
	if err := ensureMaxMapCount(); err != nil {
		warn(err.Error())
	}

	step("Construction et démarrage des services (5 à 15 minutes la première fois)")
	upArgs := []string{"up", "-d"}
	if !noBuild {
		upArgs = append(upArgs, "--build")
	}
	if err := compose(upArgs...); err != nil {
		_ = compose("ps", "-a")
		return errors.New("certains services n'ont pas démarré (voir ci-dessus). Corrigez la cause puis relancez l'installation : rien n'est perdu")
	}
	if err := waitHealthy(); err != nil {
		return err
	}

	step("Protection du journal d'audit dans la base")
	sql, err := os.ReadFile(filepath.Join(appDir, "infrastructure/database/harden.sql"))
	if err != nil {
		return err
	}
	c := composeCmd("exec", "-T", "postgres", "sh", "-c",
		`PGOPTIONS=--client-min-messages=warning psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${POSTGRES_DB:-onx}"`)
	c.Stdin = bytes.NewReader(sql)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("protection du journal d'audit : %v\n%s", err, out)
	}
	summary(fresh)
	openBrowser(envValue("ONX_PUBLIC_URL"))
	return nil
}

func summary(fresh bool) {
	u := envValue("ONX_PUBLIC_URL")
	var b strings.Builder
	fmt.Fprintf(&b, "OBSIDIAN NEXUS\n\n  Adresse       %s\n  Utilisateur   admin\n", u)
	if fresh {
		fmt.Fprintf(&b, "  Mot de passe  %s   (première connexion seulement : vous en choisirez un nouveau)\n",
			envValue("ONX_BOOTSTRAP_ADMIN_PASSWORD"))
	}
	if envValue("ONX_LOAD_DEMO_DATA") == "true" {
		b.WriteString("  Données       démonstration (chaque enregistrement est marqué DEMO)\n")
	}
	b.WriteString("\n  Le certificat est autosigné : le navigateur affiche un avertissement la première fois\n")
	b.WriteString("  (Paramètres avancés, puis Continuer). Activez ensuite la double authentification dans Settings.\n")
	fmt.Printf("\n  La plateforme fonctionne.\n\n%s", indent(b.String()))
	if fresh {
		_ = os.WriteFile(filepath.Join(appDir, "Acces-ONX.txt"), []byte(strings.ReplaceAll(b.String(), "\n", "\r\n")), 0o600)
		fmt.Printf("\n  Ces informations sont aussi dans %s\n", filepath.Join(appDir, "Acces-ONX.txt"))
	}
}

func uninstall() error {
	if !fileExists(filepath.Join(appDir, "docker-compose.yml")) {
		return errors.New("ONX n'est pas installé dans " + home)
	}
	fmt.Println("\n  Ceci supprime les conteneurs ONX ET toutes leurs données (base, événements, preuves).")
	if ask("  Tapez SUPPRIMER pour confirmer : ") != "SUPPRIMER" {
		info("Annulé")
		return nil
	}
	if err := ensureDocker(); err == nil {
		_ = compose("down", "-v", "--remove-orphans")
	}
	if err := os.RemoveAll(home); err != nil {
		return err
	}
	info("OBSIDIAN NEXUS a été supprimé.")
	return nil
}

// ----------------------------------------------------------------------------------------- docker
func ensureDocker() error {
	if _, err := exec.LookPath("docker"); err != nil {
		if runtime.GOOS == "windows" {
			warn("Docker Desktop n'est pas installé. Il est nécessaire pour faire fonctionner ONX.")
			if _, err := exec.LookPath("winget"); err == nil && yesNo("  L'installer maintenant avec winget ?", true) {
				c := exec.Command("winget", "install", "-e", "--id", "Docker.DockerDesktop", "--accept-package-agreements", "--accept-source-agreements")
				c.Stdout, c.Stderr = os.Stdout, os.Stderr
				if err := c.Run(); err != nil {
					return fmt.Errorf("installation de Docker Desktop : %v", err)
				}
				return errors.New("Docker Desktop est installé. Redémarrez Windows si on vous le demande, lancez Docker Desktop une fois (acceptez ses conditions), puis relancez ONX-Installer")
			}
			openBrowser(dockerURL)
			return errors.New("installez Docker Desktop (page ouverte dans le navigateur), lancez-le une fois, puis relancez ONX-Installer")
		}
		return errors.New("Docker est nécessaire : https://docs.docker.com/engine/install/")
	}
	if out, err := exec.Command("docker", "compose", "version").CombinedOutput(); err != nil {
		return fmt.Errorf("Docker Compose v2 est nécessaire (commande « docker compose ») : %s", strings.TrimSpace(string(out)))
	}
	if dockerUp() {
		return nil
	}
	if runtime.GOOS == "windows" {
		exe := filepath.Join(os.Getenv("ProgramFiles"), "Docker", "Docker", "Docker Desktop.exe")
		if fileExists(exe) {
			info("Démarrage de Docker Desktop...")
			_ = exec.Command(exe).Start()
		}
	}
	info("En attente de Docker (jusqu'à 3 minutes)...")
	for i := 0; i < 36; i++ {
		time.Sleep(5 * time.Second)
		if dockerUp() {
			return nil
		}
	}
	return errors.New("Docker ne répond pas. Lancez Docker Desktop, attendez qu'il indique « Engine running », puis réessayez")
}

func dockerUp() bool { return exec.Command("docker", "info").Run() == nil }

func checkMemory() error {
	out, err := exec.Command("docker", "info", "--format", "{{.MemTotal}}").Output()
	if err != nil {
		return nil
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if n > 0 && n < 5800<<20 {
		warn(fmt.Sprintf("Docker dispose de %d Mo de mémoire ; ONX a besoin d'environ 6 Go. "+
			"Dans Docker Desktop : Settings, Resources, Memory (ou fermez d'autres applications).", n>>20))
	}
	return nil
}

// OpenSearch needs vm.max_map_count >= 262144 in the Docker VM (WSL 2) or Linux host.
func ensureMaxMapCount() error {
	out, err := exec.Command("docker", "run", "--rm", "busybox:1.37", "sysctl", "-n", "vm.max_map_count").Output()
	if err == nil {
		if v, _ := strconv.Atoi(strings.TrimSpace(string(out))); v >= 262144 {
			return nil
		}
	}
	if out, err := exec.Command("docker", "run", "--rm", "--privileged", "busybox:1.37", "sysctl", "-w",
		"vm.max_map_count=262144").CombinedOutput(); err != nil {
		return fmt.Errorf("impossible de régler vm.max_map_count (%s) ; OpenSearch risque de ne pas démarrer", strings.TrimSpace(string(out)))
	}
	if runtime.GOOS == "windows" {
		persistWSLSetting()
	}
	return nil
}

// Keeps the setting across restarts of WSL 2, where Docker Desktop runs.
func persistWSLSetting() {
	p := filepath.Join(os.Getenv("USERPROFILE"), ".wslconfig")
	data, _ := os.ReadFile(p)
	text := string(data)
	if strings.Contains(text, "max_map_count") {
		return
	}
	line := `kernelCommandLine = "sysctl.vm.max_map_count=262144"`
	if strings.Contains(text, "kernelCommandLine") {
		warn("ajoutez sysctl.vm.max_map_count=262144 à kernelCommandLine dans " + p + " pour garder ce réglage après un redémarrage")
		return
	}
	if strings.Contains(text, "[wsl2]") {
		text = strings.Replace(text, "[wsl2]", "[wsl2]\r\n"+line, 1)
	} else {
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\r\n"
		}
		text += "[wsl2]\r\n" + line + "\r\n"
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err == nil {
		info("Réglage enregistré dans " + p + " (gardé après un redémarrage)")
	}
}

func composeCmd(args ...string) *exec.Cmd {
	c := exec.Command("docker", append([]string{"compose"}, args...)...)
	c.Dir = appDir
	return c
}

func compose(args ...string) error {
	c := composeCmd(args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func waitHealthy() error {
	step("Attente de la disponibilité de l'API (jusqu'à 10 minutes)")
	out, err := composeCmd("ps", "-q", "api").Output()
	id := strings.TrimSpace(string(out))
	if err != nil || id == "" {
		return errors.New("le service api n'existe pas ; relancez l'installation")
	}
	state := ""
	for i := 0; i < 120; i++ {
		o, _ := exec.Command("docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", id).Output()
		state = strings.TrimSpace(string(o))
		if state == "healthy" {
			return nil
		}
		if state == "exited" {
			break
		}
		time.Sleep(5 * time.Second)
	}
	_ = compose("logs", "--tail", "40", "api")
	return fmt.Errorf("l'API n'est pas disponible (état : %s). Les dernières lignes de son journal sont ci-dessus", state)
}

func ready() error {
	if !fileExists(filepath.Join(appDir, ".env")) {
		return errors.New("ONX n'est pas encore installé : choisissez « Installer »")
	}
	return ensureDocker()
}

// ----------------------------------------------------------------------------------------- source
// fetchSource downloads the platform as a ZIP (no git needed) and replaces appDir, keeping the
// installation's own files. ONX_SOURCE can name another URL or a local .zip file.
func fetchSource() error {
	src := os.Getenv("ONX_SOURCE")
	if src == "" {
		branch := os.Getenv("ONX_BRANCH")
		if branch == "" {
			branch = defaultBranch
		}
		src = fmt.Sprintf(repoZip, branch)
	}
	var data []byte
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		data, err = download(src)
	} else {
		data, err = os.ReadFile(src)
	}
	if err != nil {
		return fmt.Errorf("téléchargement : %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("archive invalide : %v", err)
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		return err
	}
	staging := filepath.Join(home, "app.new")
	_ = os.RemoveAll(staging)
	if err := extract(zr, staging); err != nil {
		return err
	}
	if !fileExists(filepath.Join(staging, "docker-compose.yml")) {
		return errors.New("l'archive ne contient pas docker-compose.yml")
	}
	for _, f := range preserved {
		old := filepath.Join(appDir, filepath.FromSlash(f))
		if b, err := os.ReadFile(old); err == nil {
			dst := filepath.Join(staging, filepath.FromSlash(f))
			_ = os.MkdirAll(filepath.Dir(dst), 0o755)
			if err := os.WriteFile(dst, b, 0o600); err != nil {
				return err
			}
		}
	}
	backup := filepath.Join(home, "app.old")
	_ = os.RemoveAll(backup)
	if fileExists(appDir) {
		if err := os.Rename(appDir, backup); err != nil {
			return fmt.Errorf("mise à jour impossible (un fichier du dossier %s est-il ouvert ?) : %v", appDir, err)
		}
	}
	if err := os.Rename(staging, appDir); err != nil {
		_ = os.Rename(backup, appDir)
		return err
	}
	_ = os.RemoveAll(backup)
	return nil
}

func download(url string) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s : HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

func extract(zr *zip.Reader, dst string) error {
	root, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		// GitHub archives hold one top folder (repo-branch/): strip it
		name := f.Name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		} else {
			continue
		}
		if name == "" {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			return fmt.Errorf("chemin refusé dans l'archive : %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if f.Mode()&0o111 != 0 {
			mode = 0o755
		}
		w, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(w, rc)
		rc.Close()
		w.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------------------------------ configuration
func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeEnv(demo bool, httpPort, httpsPort int) error {
	tmpl, err := os.ReadFile(filepath.Join(appDir, ".env.example"))
	if err != nil {
		return err
	}
	fernet := make([]byte, 32)
	if _, err := rand.Read(fernet); err != nil {
		return err
	}
	url := "https://localhost"
	if httpsPort != 443 {
		url += ":" + strconv.Itoa(httpsPort)
	}
	values := map[string]string{
		"ONX_SECRET_KEY":               randToken(48),
		"ONX_SECRETS_KEY":              base64.URLEncoding.EncodeToString(fernet),
		"POSTGRES_PASSWORD":            randToken(24),
		"REDIS_PASSWORD":               randToken(24),
		"MINIO_ROOT_PASSWORD":          randToken(24),
		"ONX_BOOTSTRAP_ADMIN_PASSWORD": "Onx-" + randToken(12) + "-9a!",
		"ONX_PUBLIC_URL":               url,
		"ONX_HTTP_PORT":                strconv.Itoa(httpPort),
		"ONX_HTTPS_PORT":               strconv.Itoa(httpsPort),
	}
	if demo {
		values["ONX_ENV"] = "demo"
		values["ONX_LOAD_DEMO_DATA"] = "true"
	}
	var out strings.Builder
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(tmpl), "\r\n", "\n"), "\n") {
		if k, _, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			if v, set := values[k]; set {
				line = k + "=" + v
				seen[k] = true
			}
		}
		out.WriteString(line + "\n")
	}
	for k, v := range values {
		if !seen[k] {
			out.WriteString(k + "=" + v + "\n")
		}
	}
	return os.WriteFile(filepath.Join(appDir, ".env"), []byte(out.String()), 0o600)
}

func envValue(key string) string {
	data, err := os.ReadFile(filepath.Join(appDir, ".env"))
	if err != nil {
		return ""
	}
	val := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k == key {
			val = v
		}
	}
	return val
}

func writeCert() error {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	names := []string{"localhost"}
	if host != "" && !strings.EqualFold(host, "localhost") {
		names = append(names, strings.ToLower(host))
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost", Organization: []string{"OBSIDIAN NEXUS (self-signed)"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	dir := filepath.Join(appDir, "infrastructure", "nginx", "certs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "onx.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	kb := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return os.WriteFile(filepath.Join(dir, "onx.key"), kb, 0o600)
}

func freePort(candidates ...int) int {
	for _, p := range candidates {
		l, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err == nil {
			l.Close()
			return p
		}
	}
	return 0
}

// --------------------------------------------------------------------------------------- helpers
func installHome() string {
	if h := os.Getenv("ONX_HOME"); h != "" {
		return h
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "ObsidianNexus")
		}
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".obsidian-nexus")
}

func openBrowser(url string) {
	if url == "" {
		return
	}
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		c = exec.Command("open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	_ = c.Start()
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func ask(prompt string) string {
	fmt.Print(prompt)
	s, _ := in.ReadString('\n')
	return strings.TrimSpace(s)
}

func yesNo(prompt string, def bool) bool {
	if assumeY {
		return true
	}
	hint := " [o/N] "
	if def {
		hint = " [O/n] "
	}
	a := strings.ToLower(ask(prompt + hint))
	if a == "" {
		return def
	}
	return a == "o" || a == "oui" || a == "y" || a == "yes"
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n  ") + "\n"
}

func step(s string)  { fmt.Printf("\n==> %s\n", s) }
func info(s string)  { fmt.Printf("    %s\n", s) }
func warn(s string)  { fmt.Printf("  ! %s\n", s) }
func fail(err error) { fmt.Printf("\n  x %v\n", err) }
