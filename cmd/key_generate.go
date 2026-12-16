package cmd

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fatih/color"
	"github.com/hashicorp/cli"
	"github.com/manifoldco/promptui"
	"github.com/mitchellh/go-homedir"
	"github.com/posener/complete"
	"github.com/roots/trellis-cli/command"
	"github.com/roots/trellis-cli/trellis"
)

const (
	sshKeySecret        = "TRELLIS_DEPLOY_SSH_PRIVATE_KEY"
	sshKnownHostsSecret = "TRELLIS_DEPLOY_SSH_KNOWN_HOSTS"
	deployKeyName       = "Trellis deploy"
	defaultKeyType      = "ed25519"
)

const slowKeygenNoticeThresholdBits = 8192

func NewKeyGenerateCommand(ui cli.Ui, trellis *trellis.Trellis) *KeyGenerateCommand {
	c := &KeyGenerateCommand{UI: ui, Trellis: trellis}
	c.init()
	return c
}

type KeyGenerateCommand struct {
	UI           cli.Ui
	Trellis      *trellis.Trellis
	bitsInput    string
	flags        *flag.FlagSet
	keyType      string
	knownHosts   string
	name         string
	noGithub     bool
	noProvision  bool
	path         string
	provisionEnv string
	repo         string
}

func (c *KeyGenerateCommand) init() {
	c.flags = flag.NewFlagSet("", flag.ContinueOnError)
	c.flags.Usage = func() { c.UI.Info(c.Help()) }
	c.flags.BoolVar(&c.noGithub, "no-github", false, "Skips creating a GitHub secret and deploy key")
	c.flags.BoolVar(&c.noProvision, "no-provision", false, "Skips provisioning the environment after key is generated")
	c.flags.StringVar(&c.name, "name", "", "Base name of SSH key, the type is appended (Default: trellis_<site_name>).")
	c.flags.StringVar(&c.keyType, "type", defaultKeyType, "Type of SSH key: ed25519 (default), ecdsa or rsa")
	c.flags.StringVar(&c.bitsInput, "bits", "", fmt.Sprintf("Key size in bits: %s", sshKeyBitsUsage()))
	c.flags.StringVar(&c.knownHosts, "known-hosts", "", "Comma-separated list of SSH known hosts (optional)")
	c.flags.StringVar(&c.path, "path", "", "Path of private key (Default: $HOME/.ssh)")
	c.flags.StringVar(&c.provisionEnv, "provision", "", "Environment to provision after key is generated")
	c.flags.StringVar(&c.repo, "repo", "", "Repository to add the GitHub secret and deploy key to. Format: OWNER/REPO")
}

func (c *KeyGenerateCommand) Run(args []string) int {
	if err := c.Trellis.LoadProject(); err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	if err := c.flags.Parse(args); err != nil {
		return 1
	}

	args = c.flags.Args()

	commandArgumentValidator := &CommandArgumentValidator{required: 0, optional: 0}
	commandArgumentErr := commandArgumentValidator.validate(args)
	if commandArgumentErr != nil {
		c.UI.Error(commandArgumentErr.Error())
		c.UI.Output(c.Help())
		return 1
	}

	keyType, err := lookupSSHKeyType(c.keyType)
	if err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	if !c.noGithub {
		_, err := exec.LookPath("gh")
		if err != nil {
			c.UI.Error("Error: GitHub CLI not found")
			c.UI.Error("gh command must be available to interact with GitHub")
			c.UI.Error("See https://cli.github.com")
			c.UI.Error("")
			c.UI.Error("To skip GitHub integration, re-run this command with the --no-github option.")
			return 1
		}

		_, err = command.Cmd("gh", []string{"auth", "status"}).Output()
		if err != nil {
			c.UI.Error("Error: GitHub CLI is not authenticated.")
			c.UI.Error("Run `gh auth login` first.")
			c.UI.Error("")
			c.UI.Error("To skip GitHub integration, re-run this command with the --no-github option.")
			return 1
		}
	}

	if c.name == "" {
		siteName, _, siteErr := c.Trellis.MainSiteFromEnvironment("development")
		if siteErr != nil {
			c.UI.Error(siteErr.Error())
			return 1
		}

		c.name = fmt.Sprintf("trellis_%s", strings.ReplaceAll(siteName, ".", "_"))
	}

	hasBits := false
	c.flags.Visit(func(f *flag.Flag) {
		if f.Name == "bits" {
			hasBits = true
		}
	})

	bits, err := keyType.resolveBits(c.bitsInput, hasBits)
	if err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	c.name = fmt.Sprintf("%s_%s", c.name, keyType.name)
	publicKeyName := fmt.Sprintf("%s.pub", c.name)

	if c.path == "" {
		homePath, _ := homedir.Dir()
		path := filepath.Join(homePath, ".ssh")
		c.path = path
	}

	keyPath := filepath.Join(c.path, c.name)
	publicKeyPath := filepath.Join(c.path, publicKeyName)
	trellisPublicKeysPath := filepath.Join(c.Trellis.Path, "public_keys")
	trellisPublicKeyPath := filepath.Join(trellisPublicKeysPath, publicKeyName)
	_ = os.Mkdir(trellisPublicKeysPath, os.ModePerm)

	keyExists, _ := os.Stat(keyPath)
	publicKeyExists, _ := os.Stat(trellisPublicKeyPath)

	if keyExists != nil || publicKeyExists != nil {
		c.UI.Error("Error: keys already exist. Delete them first if you want to re-generate a new key.")
		c.UI.Error(fmt.Sprintf("Private key: %s", keyPath))
		c.UI.Error(fmt.Sprintf("Public key: %s", trellisPublicKeyPath))
		return 1
	}

	if !keyType.isStandardBits(bits) {
		c.UI.Warn(fmt.Sprintf("Warning: %d is not a standard %s key size (standard sizes: %s).", bits, keyType.name, joinWithOr(bitStrings(keyType.sizes.standard))))
		c.UI.Warn("The size of the generated key is not guaranteed to match the requested size.")
	}

	if bits >= slowKeygenNoticeThresholdBits {
		c.UI.Info(fmt.Sprintf("Generating a %d-bit %s key, this can take a while...", bits, keyType.name))
	}

	if err := generateKey(deployKeyName, keyPath, keyType, bits); err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	c.UI.Info(fmt.Sprintf("%s Generated SSH key [%s]", color.GreenString("[✓]"), keyPath))

	err = os.Rename(publicKeyPath, trellisPublicKeyPath)

	if err != nil {
		c.UI.Error("Error: could not move public key")
		c.UI.Error(err.Error())
		return 1
	}

	c.UI.Info(fmt.Sprintf("%s Moved public key [%s]", color.GreenString("[✓]"), trellisPublicKeyPath))

	if c.noGithub {
		// the rest of the command is all GitHub integration
		return 0
	}

	if err := setPrivateKeySecret(keyPath, c.repo); err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	c.UI.Info(fmt.Sprintf("%s GitHub private key secret set [%s]", color.GreenString("[✓]"), sshKeySecret))

	if err := setDeployKey(deployKeyName, trellisPublicKeyPath, c.repo); err != nil {
		c.UI.Error(err.Error())
		return 1
	}

	c.UI.Info(fmt.Sprintf("%s GitHub deploy key added [%s]", color.GreenString("[✓]"), deployKeyName))

	if c.knownHosts == "" {
		hosts, err := getAnsibleHosts()
		if err != nil {
			c.UI.Warn("Warning: could not get Ansible hosts as defaults for known hosts")
		}

		c.UI.Info("\nBefore the new SSH key can be used, GitHub's action runner also needs one or more SSH known hosts.")
		c.UI.Info(fmt.Sprintf("The following hosts were automatically detected: %s", strings.Join(hosts, ", ")))
		c.UI.Info("If that list of hosts is correct, you can accept the default. Or provide a comma-separated list of hosts instead.\n")

		prompt := promptui.Prompt{
			Label:   "SSH known hosts (comma-separated list)",
			Default: strings.Join(hosts, ", "),
		}

		hostsInput, err := prompt.Run()
		c.knownHosts = hostsInput

		if err != nil {
			c.UI.Error("Aborting: no known hosts provided")
			return 1
		}
	}

	if err := setSshKnownHostsSecret(sshKnownHostsSecret, c.knownHosts, c.repo); err != nil {
		c.UI.Error("Error: could not set SSH known hosts.")
		c.UI.Error(err.Error())
		return 1
	}

	c.UI.Info(fmt.Sprintf("%s GitHub known hosts secret set [%s]", color.GreenString("[✓]"), sshKnownHostsSecret))

	if c.noProvision {
		// the rest of the command is environment provisioning
		return 0
	}

	if c.provisionEnv == "" {
		c.UI.Info("\nThe public key will not be usable until it's added to your server.")
		prompt := promptui.Prompt{
			Label:     "Provision now and apply the new public key",
			IsConfirm: true,
		}
		_, err = prompt.Run()

		if err != nil {
			return 0
		}

		environments := c.Trellis.EnvironmentNames()

		envPrompt := promptui.Select{
			Label: "Select environment to provision",
			Items: environments,
			Size:  len(environments),
		}

		i, _, err := envPrompt.Run()

		if err != nil {
			c.UI.Error("Provision aborted")
			return 0
		}
		c.provisionEnv = environments[i]
	}

	provisionCmd := NewProvisionCommand(c.UI, c.Trellis)
	return provisionCmd.Run([]string{"--tags", "users", c.provisionEnv})
}

func (c *KeyGenerateCommand) Synopsis() string {
	return "Generates an SSH key for Trellis deploys"
}

func (c *KeyGenerateCommand) Help() string {
	helpText := `
Usage: trellis key generate

Generates an ed25519 SSH key by default (see --type) for Trellis deploys with GitHub integration.

* public key is created in 'trellis/public_keys' and added as a GitHub Deploy Key
* private key is created in '$HOME/.ssh' and added as a GitHub Secret (so its accessible within GitHub Actions)

This command relies on the GitHub CLI being installed and authenticated properly.
See https://cli.github.com for more details and installation instructions.

The GitHub repo used is detected automatically by the GitHub CLI.
This command will fail if there's no GitHub repo or you don't have access to it.

To skip the GitHub specific parts, use the --no-github option:

  $ trellis key generate --no-github

Specify a custom key name (the type is appended, so this creates my_key_ed25519):

  $ trellis key generate --name "my_key"

Generate an RSA key instead of the default type:

  $ trellis key generate --type rsa

Generate a key with a specific size (valid sizes: {{bitsSizes}}):

  $ trellis key generate --type rsa --bits 3072

Generate private key in a specific path:

  $ trellis key generate --path ~/my_keys

Specify a repository to add the GitHub secret and deploy key to:

  $ trellis key generate --repo MyOrg/MyBedrockRepo

To skip provisioning, use the --no-provision option:
  
  $ trellis key generate --no-provision

Options:
      --bits           {{bits}}
      --known-hosts    Comma-separated list of SSH known hosts (optional)
      --name           Base name of SSH key, the type is appended (Default: trellis_<site_name>)
      --no-github      Skips creating a GitHub secret and deploy key
      --path           Path for private key (Default: $HOME/.ssh)
      --[no-]provision Name of environment to provision after key is generated
      --repo           Repository to add the GitHub secret and deploy key to (Format: OWNER/REPO)
      --type           Type of SSH key: ed25519 (default), ecdsa or rsa
  -h, --help           show this help
`

	helpText = strings.ReplaceAll(helpText, "{{bits}}", sshKeyBitsDescription())
	helpText = strings.ReplaceAll(helpText, "{{bitsSizes}}", sshKeyBitsUsage())

	return strings.TrimSpace(helpText)
}

func (c *KeyGenerateCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *KeyGenerateCommand) AutocompleteFlags() complete.Flags {
	var environmentNames []string

	if err := c.Trellis.LoadProject(); err == nil {
		environmentNames = c.Trellis.EnvironmentNames()
	}

	return complete.Flags{
		"--bits":        complete.PredictNothing,
		"--known-hosts": complete.PredictNothing,
		"--name":        complete.PredictNothing,
		"--no-github":   complete.PredictNothing,
		"--path":        complete.PredictDirs(""),
		"--provision":   complete.PredictSet(environmentNames...),
		"--repo":        complete.PredictNothing,
		"--type":        complete.PredictSet(sshKeyTypeNames()...),
	}
}

func githubCLI(args ...string) error {
	ghCmd := command.Cmd("gh", args)
	ghCmd.Stdout = io.Discard
	ghCmd.Stderr = os.Stderr

	return ghCmd.Run()
}

func generateKey(name string, path string, keyType sshKeyType, bits int) error {
	keygenArgs := keyType.keygenArgs(bits)
	keygenArgs = append(keygenArgs, "-C", name, "-f", path, "-P", "")
	sshKeygen := command.Cmd("ssh-keygen", keygenArgs)
	sshKeygen.Stdout = io.Discard
	sshKeygen.Stderr = os.Stderr
	err := sshKeygen.Run()

	if err != nil {
		return fmt.Errorf("Error: could not generate SSH key\n%v", err)
	}

	return nil
}

func getAnsibleHosts() (hosts []string, err error) {
	args := []string{"all", "--list-hosts", "--limit", "!development"}
	hostsOutput, err := command.Cmd("ansible", args).Output()

	if err != nil {
		return nil, err
	}

	hosts = parseAnsibleHosts(string(hostsOutput))

	if len(hosts) == 0 {
		return nil, errors.New("No hosts found by Ansible. This is either a bug in trellis-cli or your host files are invalid.")
	}

	return hosts, nil
}

/*

Parses the output of `ansible all --list-hosts` into a slice of host strings

Example input:
  hosts (3):
    192.168.56.5
    192.168.56.10
    your_server_hostname
*/

func parseAnsibleHosts(output string) (hosts []string) {
	lines := strings.SplitSeq(string(output), "\n")

	for host := range lines {
		host = strings.TrimSpace(host)

		if strings.HasPrefix(host, "hosts (") || host == "" {
			continue
		}

		// remove default placeholder since it will cause  an error
		// this isn't ideal, but it will do
		if host == "your_server_hostname" {
			continue
		}

		hosts = append(hosts, host)
	}

	return hosts
}

func keyscanHosts(hosts []string) (knownHosts []string) {
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		output, err := command.Cmd("ssh-keyscan", []string{"-t", "ed25519", "-H", "-T", "1", host}).Output()

		if err == nil {
			knownHosts = append(knownHosts, string(output))
		}
	}

	return knownHosts
}

func setDeployKey(name string, path string, repo string) error {
	publicKeyContent, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("Error: could not read SSH public key file\n%v", err)
	}

	publicKeyContent = bytes.TrimSuffix(publicKeyContent, []byte("\n"))
	title := fmt.Sprintf("title=%s", name)
	key := fmt.Sprintf("key=%s", string(publicKeyContent))
	endpoint := "repos/{owner}/{repo}/keys"
	if repo != "" {
		endpoint = strings.Replace(endpoint, "{owner}/{repo}", repo, 1)
	}

	err = githubCLI("api", endpoint, "-f", title, "-f", key, "-f", "read_only=true")
	if err != nil {
		return fmt.Errorf("Error: could not create GitHub deploy key\n%v", err)
	}

	return nil
}

func setPrivateKeySecret(path string, repo string) error {
	privateKeyContent, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("Error: could not read SSH private key file\n%v", err)
	}

	ghCLIArgs := []string{"secret", "set", sshKeySecret, "--body", string(privateKeyContent)}
	if repo != "" {
		ghCLIArgs = append(ghCLIArgs, "--repo", repo)
	}

	err = githubCLI(ghCLIArgs...)
	if err != nil {
		return fmt.Errorf("could not set GitHub secret\n%v", err)
	}

	return nil
}

func setSshKnownHostsSecret(sshKnownHostsSecret string, knownHosts string, repo string) error {
	sshKnownHosts := keyscanHosts(strings.Split(knownHosts, ","))
	if len(sshKnownHosts) == 0 {
		return fmt.Errorf("ssh-keyscan command failed for all hosts: %s", sshKnownHosts)
	}

	ghCLIArgs := []string{"secret", "set", sshKnownHostsSecret, "--body", strings.Join(sshKnownHosts, "\n")}
	if repo != "" {
		ghCLIArgs = append(ghCLIArgs, "--repo", repo)
	}

	err := githubCLI(ghCLIArgs...)
	if err != nil {
		return fmt.Errorf("Error: could not set GitHub secret\n%v", err)
	}

	return nil
}

type keySizes struct {
	defaultBits int
	allowedBits []int
	minBits     int
	maxBits     int
	standard    []int
}

type sshKeyType struct {
	name  string
	sizes *keySizes
}

var sshKeyTypes = []sshKeyType{
	{name: "ed25519"},
	{name: "ecdsa", sizes: &keySizes{defaultBits: 384, allowedBits: []int{256, 384, 521}}},
	{name: "rsa", sizes: &keySizes{defaultBits: 4096, minBits: 3072, maxBits: 16384, standard: []int{3072, 4096, 8192}}},
}

func sshKeyTypeNames() []string {
	names := make([]string, 0, len(sshKeyTypes))
	for _, keyType := range sshKeyTypes {
		names = append(names, keyType.name)
	}

	return names
}

func lookupSSHKeyType(name string) (sshKeyType, error) {
	normalizedName := strings.ToLower(strings.TrimSpace(name))
	if normalizedName == "" {
		normalizedName = defaultKeyType
	}

	for _, keyType := range sshKeyTypes {
		if keyType.name == normalizedName {
			return keyType, nil
		}
	}

	return sshKeyType{}, fmt.Errorf("Error: invalid key type %q. Valid types: %s", name, strings.Join(sshKeyTypeNames(), ", "))
}

func (t sshKeyType) resolveBits(input string, hasBits bool) (int, error) {
	if t.sizes == nil && hasBits {
		return 0, fmt.Errorf("Error: --bits cannot be used with %s keys (the size is fixed). Use --type %s", t.name, joinWithOr(sizedSSHKeyTypeNames()))
	}

	if t.sizes == nil {
		return 0, nil
	}

	if !hasBits {
		return t.sizes.defaultBits, nil
	}

	bits, err := strconv.Atoi(strings.TrimSpace(input))
	if err != nil {
		return 0, fmt.Errorf("Error: invalid --bits value %q. Use a whole number", input)
	}

	if len(t.sizes.allowedBits) > 0 && !slices.Contains(t.sizes.allowedBits, bits) {
		return 0, fmt.Errorf("Error: invalid %s key size %d. Valid sizes: %s", t.name, bits, strings.Join(bitStrings(t.sizes.allowedBits), ", "))
	}

	if len(t.sizes.allowedBits) == 0 && (bits < t.sizes.minBits || bits > t.sizes.maxBits) {
		return 0, fmt.Errorf("Error: invalid %s key size %d. Must be between %d and %d", t.name, bits, t.sizes.minBits, t.sizes.maxBits)
	}

	return bits, nil
}

func (t sshKeyType) isStandardBits(bits int) bool {
	if t.sizes == nil || len(t.sizes.standard) == 0 {
		return true
	}

	return slices.Contains(t.sizes.standard, bits)
}

func (t sshKeyType) keygenArgs(bits int) []string {
	args := []string{"-t", t.name}
	if t.sizes == nil {
		return args
	}

	return append(args, "-b", strconv.Itoa(bits))
}

func (s keySizes) usage() string {
	if len(s.allowedBits) > 0 {
		return joinWithOr(bitStrings(s.allowedBits))
	}

	usage := fmt.Sprintf("%d to %d", s.minBits, s.maxBits)
	if len(s.standard) == 0 {
		return usage
	}

	return fmt.Sprintf("%s (standard sizes %s)", usage, joinWithOr(bitStrings(s.standard)))
}

func sizedSSHKeyTypeNames() []string {
	names := []string{}
	for _, keyType := range sshKeyTypes {
		if keyType.sizes == nil {
			continue
		}

		names = append(names, keyType.name)
	}

	return names
}

func sshKeyBitsUsage() string {
	usages := []string{}
	for _, keyType := range sshKeyTypes {
		if keyType.sizes == nil {
			continue
		}

		usages = append(usages, fmt.Sprintf("%s %s", keyType.name, keyType.sizes.usage()))
	}

	return strings.Join(usages, "; ")
}

func sshKeyBitsDescription() string {
	defaults := []string{}
	for _, keyType := range sshKeyTypes {
		if keyType.sizes == nil {
			continue
		}

		defaults = append(defaults, fmt.Sprintf("%d for %s", keyType.sizes.defaultBits, keyType.name))
	}

	return fmt.Sprintf("Key size in bits for %s (Default: %s)", joinWithOr(sizedSSHKeyTypeNames()), strings.Join(defaults, ", "))
}

func bitStrings(bits []int) []string {
	values := make([]string, 0, len(bits))
	for _, value := range bits {
		values = append(values, strconv.Itoa(value))
	}

	return values
}

func joinWithOr(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}

	last := len(items) - 1

	return fmt.Sprintf("%s or %s", strings.Join(items[:last], ", "), items[last])
}
