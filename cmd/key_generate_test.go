package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/roots/trellis-cli/command"
	"github.com/roots/trellis-cli/trellis"
)

func TestKeyGenerateRunValidations(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()

	cases := []struct {
		name            string
		projectDetected bool
		args            []string
		out             string
		code            int
	}{
		{
			"no_project",
			false,
			nil,
			"No Trellis project detected",
			1,
		},
		{
			"too_many_args",
			true,
			[]string{"foo"},
			"Error: too many arguments",
			1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ui := cli.NewMockUi()
			trellis := trellis.NewMockTrellis(tc.projectDetected)
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run(tc.args)

			if code != tc.code {
				t.Errorf("expected code %d to be %d", code, tc.code)
			}

			combined := ui.OutputWriter.String() + ui.ErrorWriter.String()

			if !strings.Contains(combined, tc.out) {
				t.Errorf("expected output %q to contain %q", combined, tc.out)
			}
		})
	}
}

func TestKeyGenerateNewKey(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--path", tmpDir, "--no-github"})

	if code != 0 {
		t.Errorf("expected code %d to be %d", code, 0)
	}

	combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
	expected := fmt.Sprintf("Generated SSH key [%s]", filepath.Join(tmpDir, "trellis_example_com_ed25519"))

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}

	expected = fmt.Sprintf("Moved public key [%s]", filepath.Join(trellis.Path, "public_keys", "trellis_example_com_ed25519.pub"))

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}
}

func TestKeyGenerateNewKeyWithName(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--name", "my_key", "--path", tmpDir, "--no-github"})

	if code != 0 {
		t.Errorf("expected code %d to be %d", code, 0)
	}

	combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
	expected := fmt.Sprintf("Generated SSH key [%s]", filepath.Join(tmpDir, "my_key_ed25519"))

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}

	expected = fmt.Sprintf("Moved public key [%s]", filepath.Join(trellis.Path, "public_keys", "my_key_ed25519.pub"))

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}
}

func TestKeyGenerateTypes(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}

	cases := []struct {
		name         string
		typeFlag     string
		keyType      string
		publicPrefix string
	}{
		{"ed25519", "ed25519", "ed25519", "ssh-ed25519 "},
		{"ecdsa", "ecdsa", "ecdsa", "ecdsa-sha2-nistp384 "},
		{"rsa", "rsa", "rsa", "ssh-rsa "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if testing.Short() && tc.keyType == "rsa" {
				t.Skip("skipping real RSA-4096 key generation in short mode")
			}

			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run([]string{"--type", tc.typeFlag, "--path", tmpDir, "--no-github"})

			if code != 0 {
				t.Errorf("expected code %d to be %d", code, 0)
			}

			combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
			keyName := fmt.Sprintf("trellis_example_com_%s", tc.keyType)
			expected := fmt.Sprintf("Generated SSH key [%s]", filepath.Join(tmpDir, keyName))

			if !strings.Contains(combined, expected) {
				t.Errorf("expected output %q to contain %q", combined, expected)
			}

			publicKeyPath := filepath.Join(trellis.Path, "public_keys", keyName+".pub")
			expected = fmt.Sprintf("Moved public key [%s]", publicKeyPath)

			if !strings.Contains(combined, expected) {
				t.Errorf("expected output %q to contain %q", combined, expected)
			}

			publicKey, err := os.ReadFile(publicKeyPath)
			if err != nil {
				t.Fatal(err)
			}

			if !strings.HasPrefix(string(publicKey), tc.publicPrefix) {
				t.Errorf("expected public key to start with %q, got %q", tc.publicPrefix, string(publicKey))
			}
		})
	}
}

func TestKeyGenerateInvalidType(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--type", "dsa", "--path", tmpDir, "--no-github"})

	if code != 1 {
		t.Errorf("expected code %d to be %d", code, 1)
	}

	combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
	expected := "Error: invalid key type \"dsa\". Valid types: ed25519, ecdsa, rsa"

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 0 {
		t.Errorf("expected no files to be created, got %d", len(entries))
	}
}

func TestKeyGenerateTypeArgs(t *testing.T) {
	cases := []struct {
		name     string
		keyType  string
		typeArgs []string
		expected []string
	}{
		{"default", "ed25519", nil, []string{"-t", "ed25519", "-C", "Trellis deploy"}},
		{"ed25519", "ed25519", []string{"--type", "ed25519"}, []string{"-t", "ed25519", "-C", "Trellis deploy"}},
		{"ecdsa", "ecdsa", []string{"--type", "ecdsa"}, []string{"-t", "ecdsa", "-b", "384", "-C", "Trellis deploy"}},
		{"rsa", "rsa", []string{"--type", "rsa"}, []string{"-t", "rsa", "-b", "4096", "-C", "Trellis deploy"}},
		{"rsa_3072", "rsa", []string{"--type", "rsa", "--bits", "3072"}, []string{"-t", "rsa", "-b", "3072", "-C", "Trellis deploy"}},
		{"rsa_16384", "rsa", []string{"--type", "rsa", "--bits", "16384"}, []string{"-t", "rsa", "-b", "16384", "-C", "Trellis deploy"}},
		{"rsa_leading_zero", "rsa", []string{"--type", "rsa", "--bits", "010000"}, []string{"-t", "rsa", "-b", "10000", "-C", "Trellis deploy"}},
		{"rsa_padded", "rsa", []string{"--type", "rsa", "--bits", " 3072 "}, []string{"-t", "rsa", "-b", "3072", "-C", "Trellis deploy"}},
		{"ecdsa_256", "ecdsa", []string{"--type", "ecdsa", "--bits", "256"}, []string{"-t", "ecdsa", "-b", "256", "-C", "Trellis deploy"}},
		{"ecdsa_521", "ecdsa", []string{"--type", "ecdsa", "--bits", "521"}, []string{"-t", "ecdsa", "-b", "521", "-C", "Trellis deploy"}},
		{"uppercase", "ecdsa", []string{"--type", "ECDSA"}, []string{"-t", "ecdsa", "-b", "384", "-C", "Trellis deploy"}},
		{"padded", "ed25519", []string{"--type", " ed25519 "}, []string{"-t", "ed25519", "-C", "Trellis deploy"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			mockExecCommand := func(command string, args []string) *exec.Cmd {
				cs := []string{"-test.run=TestKeyGenerateHelperProcess", "--", command}
				cs = append(cs, args...)
				cmd := exec.Command(os.Args[0], cs...)
				cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", fmt.Sprintf("GO_TEST_HELPER_TMP_PATH=%s", tmpDir)}
				return cmd
			}

			command.Mock(mockExecCommand)
			defer command.Restore()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run(slices.Concat(tc.typeArgs, []string{"--path", tmpDir, "--no-github"}))

			if code != 0 {
				combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
				t.Errorf("expected code %d to be %d, output: %q", code, 0, combined)
			}

			recorded, err := os.ReadFile(filepath.Join(tmpDir, "ssh-keygen-args"))
			if err != nil {
				t.Fatal(err)
			}

			keyName := fmt.Sprintf("trellis_example_com_%s", tc.keyType)
			expected := slices.Concat(tc.expected, []string{"-f", filepath.Join(tmpDir, keyName), "-P", ""})
			actual := strings.Split(string(recorded), "\x00")

			if !reflect.DeepEqual(actual, expected) {
				t.Errorf("expected ssh-keygen args %q to equal %q", actual, expected)
			}
		})
	}
}

func TestKeyGenerateExistingPrivateKey(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	privateKeyPath := filepath.Join(tmpDir, "trellis_example_com_ed25519")
	if err := os.WriteFile(privateKeyPath, []byte{}, 0666); err != nil {
		t.Fatal(err)
	}

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--path", tmpDir, "--no-github"})

	if code != 1 {
		t.Errorf("expected code %d to be %d", code, 1)
	}

	combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
	expected := "keys already exist."

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}
}

func TestKeyGenerateExistingPublicKey(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(trellis.Path, "public_keys"), os.ModePerm); err != nil {
		t.Fatal(err)
	}
	publicKeyPath := filepath.Join(trellis.Path, "public_keys", "trellis_example_com_ed25519.pub")
	err := os.WriteFile(publicKeyPath, []byte{}, 0666)

	if err != nil {
		t.Fatal(err)
	}

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--path", tmpDir, "--no-github"})

	if code != 1 {
		t.Errorf("expected code %d to be %d", code, 1)
	}

	combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
	expected := "keys already exist."

	if !strings.Contains(combined, expected) {
		t.Errorf("expected output %q to contain %q", combined, expected)
	}
}

func TestKeyGenerateKeyscan(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	// fake gh binary to satisfy ok.LookPath
	ghPath := filepath.Join(tmpDir, "gh")
	_, _ = os.OpenFile(ghPath, os.O_CREATE, 0555)
	path := os.Getenv("PATH")
	t.Setenv("PATH", fmt.Sprintf("PATH=%s:%s", path, tmpDir))

	mockExecCommand := func(command string, args []string) *exec.Cmd {
		cs := []string{"-test.run=TestKeyGenerateHelperProcess", "--", command}
		cs = append(cs, args...)
		cmd := exec.Command(os.Args[0], cs...)
		cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", fmt.Sprintf("GO_TEST_HELPER_TMP_PATH=%s", tmpDir)}
		return cmd
	}

	command.Mock(mockExecCommand)
	defer command.Restore()

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--path", tmpDir, "--known-hosts", "example.test,example.com"})

	if code != 0 {
		t.Errorf("expected code %d to be %d", code, 0)
	}
}

func TestParseAnsibleHosts(t *testing.T) {
	output := `
  hosts (3):
    192.168.56.5
    192.168.56.10
    your_server_hostname
`

	hosts := parseAnsibleHosts(output)

	expectedHosts := []string{
		"192.168.56.5",
		"192.168.56.10",
	}

	if !reflect.DeepEqual(hosts, expectedHosts) {
		t.Errorf("expected hosts %q to equal %q", hosts, expectedHosts)
	}
}

func TestKeyGenerateInvalidBits(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		expected string
	}{
		{"rsa_below_minimum", []string{"--type", "rsa", "--bits", "3071"}, "Error: invalid rsa key size 3071. Must be between 3072 and 16384"},
		{"rsa_2048", []string{"--type", "rsa", "--bits", "2048"}, "Error: invalid rsa key size 2048. Must be between 3072 and 16384"},
		{"rsa_above_maximum", []string{"--type", "rsa", "--bits", "16385"}, "Error: invalid rsa key size 16385. Must be between 3072 and 16384"},
		{"rsa_zero", []string{"--type", "rsa", "--bits", "0"}, "Error: invalid rsa key size 0. Must be between 3072 and 16384"},
		{"rsa_negative", []string{"--type", "rsa", "--bits", "-1"}, "Error: invalid rsa key size -1. Must be between 3072 and 16384"},
		{"ecdsa_unsupported", []string{"--type", "ecdsa", "--bits", "400"}, "Error: invalid ecdsa key size 400. Valid sizes: 256, 384, 521"},
		{"ecdsa_zero", []string{"--type", "ecdsa", "--bits", "0"}, "Error: invalid ecdsa key size 0. Valid sizes: 256, 384, 521"},
		{"ed25519_fixed", []string{"--type", "ed25519", "--bits", "256"}, "Error: --bits cannot be used with ed25519 keys (the size is fixed). Use --type ecdsa or rsa"},
		{"ed25519_zero", []string{"--type", "ed25519", "--bits", "0"}, "Error: --bits cannot be used with ed25519 keys (the size is fixed). Use --type ecdsa or rsa"},
		{"default_type_fixed", []string{"--bits", "4096"}, "Error: --bits cannot be used with ed25519 keys (the size is fixed). Use --type ecdsa or rsa"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			mockExecCommand := func(command string, args []string) *exec.Cmd {
				cs := []string{"-test.run=TestKeyGenerateHelperProcess", "--", command}
				cs = append(cs, args...)
				cmd := exec.Command(os.Args[0], cs...)
				cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", fmt.Sprintf("GO_TEST_HELPER_TMP_PATH=%s", tmpDir)}
				return cmd
			}

			command.Mock(mockExecCommand)
			defer command.Restore()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run(slices.Concat(tc.args, []string{"--path", tmpDir, "--no-github"}))

			if code != 1 {
				t.Errorf("expected code %d to be %d", code, 1)
			}

			combined := ui.OutputWriter.String() + ui.ErrorWriter.String()

			if !strings.Contains(combined, tc.expected) {
				t.Errorf("expected output %q to contain %q", combined, tc.expected)
			}

			entries, err := os.ReadDir(tmpDir)
			if err != nil {
				t.Fatal(err)
			}

			if len(entries) != 0 {
				t.Errorf("expected ssh-keygen not to run and no files to be created, got %d", len(entries))
			}
		})
	}
}

func TestKeyGenerateNonStandardBitsWarning(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		expected string
	}{
		{"default", []string{"--type", "rsa"}, ""},
		{"standard_rsa", []string{"--type", "rsa", "--bits", "8192"}, ""},
		{"standard_ecdsa", []string{"--type", "ecdsa", "--bits", "521"}, ""},
		{"non_standard_rsa", []string{"--type", "rsa", "--bits", "3584"}, "Warning: 3584 is not a standard rsa key size (standard sizes: 3072, 4096 or 8192)."},
		{"odd_rsa", []string{"--type", "rsa", "--bits", "4097"}, "Warning: 4097 is not a standard rsa key size (standard sizes: 3072, 4096 or 8192)."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			mockExecCommand := func(command string, args []string) *exec.Cmd {
				cs := []string{"-test.run=TestKeyGenerateHelperProcess", "--", command}
				cs = append(cs, args...)
				cmd := exec.Command(os.Args[0], cs...)
				cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", fmt.Sprintf("GO_TEST_HELPER_TMP_PATH=%s", tmpDir)}
				return cmd
			}

			command.Mock(mockExecCommand)
			defer command.Restore()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run(slices.Concat(tc.args, []string{"--path", tmpDir, "--no-github"}))

			if code != 0 {
				t.Errorf("expected code %d to be %d", code, 0)
			}

			warnings := ui.ErrorWriter.String()

			if tc.expected == "" {
				if strings.Contains(warnings, "is not a standard") {
					t.Errorf("expected no warning, got %q", warnings)
				}

				return
			}

			if !strings.Contains(warnings, tc.expected) {
				t.Errorf("expected warnings %q to contain %q", warnings, tc.expected)
			}

			note := "The size of the generated key is not guaranteed to match the requested size."
			if !strings.Contains(warnings, note) {
				t.Errorf("expected warnings %q to contain %q", warnings, note)
			}
		})
	}
}

func TestKeyGenerateLargeKeyNotice(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		hasNotice bool
	}{
		{"default_rsa", []string{"--type", "rsa"}, false},
		{"rsa_8192", []string{"--type", "rsa", "--bits", "8192"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			mockExecCommand := func(command string, args []string) *exec.Cmd {
				cs := []string{"-test.run=TestKeyGenerateHelperProcess", "--", command}
				cs = append(cs, args...)
				cmd := exec.Command(os.Args[0], cs...)
				cmd.Env = []string{"GO_WANT_HELPER_PROCESS=1", fmt.Sprintf("GO_TEST_HELPER_TMP_PATH=%s", tmpDir)}
				return cmd
			}

			command.Mock(mockExecCommand)
			defer command.Restore()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run(slices.Concat(tc.args, []string{"--path", tmpDir, "--no-github"}))

			if code != 0 {
				t.Errorf("expected code %d to be %d", code, 0)
			}

			hasNotice := strings.Contains(ui.OutputWriter.String(), "this can take a while")

			if hasNotice != tc.hasNotice {
				t.Errorf("expected notice to be %t, output: %q", tc.hasNotice, ui.OutputWriter.String())
			}
		})
	}
}

func TestKeyGenerateWarningNotShownWhenKeysExist(t *testing.T) {
	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	privateKeyPath := filepath.Join(tmpDir, "trellis_example_com_rsa")
	if err := os.WriteFile(privateKeyPath, []byte{}, 0666); err != nil {
		t.Fatal(err)
	}

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--type", "rsa", "--bits", "3584", "--path", tmpDir, "--no-github"})

	if code != 1 {
		t.Errorf("expected code %d to be %d", code, 1)
	}

	if strings.Contains(ui.ErrorWriter.String(), "is not a standard") {
		t.Errorf("expected no size warning when keys already exist, got %q", ui.ErrorWriter.String())
	}
}

func TestKeyGenerateBitsNotANumber(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"letters", "abc"},
		{"hex", "0x1000"},
		{"underscore", "3_072"},
		{"empty", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer trellis.LoadFixtureProject(t)()
			trellis := trellis.NewTrellis()

			tmpDir := t.TempDir()

			ui := cli.NewMockUi()
			keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

			code := keyGenerateCommand.Run([]string{"--type", "rsa", fmt.Sprintf("--bits=%s", tc.value), "--path", tmpDir, "--no-github"})

			if code != 1 {
				t.Errorf("expected code %d to be %d", code, 1)
			}

			combined := ui.OutputWriter.String() + ui.ErrorWriter.String()
			expected := fmt.Sprintf("Error: invalid --bits value %q. Use a whole number", tc.value)

			if !strings.Contains(combined, expected) {
				t.Errorf("expected output %q to contain %q", combined, expected)
			}

			entries, err := os.ReadDir(tmpDir)
			if err != nil {
				t.Fatal(err)
			}

			if len(entries) != 0 {
				t.Errorf("expected no files to be created, got %d", len(entries))
			}
		})
	}
}

func TestKeyGenerateBitsSelectsCurve(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}

	defer trellis.LoadFixtureProject(t)()
	trellis := trellis.NewTrellis()

	tmpDir := t.TempDir()

	ui := cli.NewMockUi()
	keyGenerateCommand := NewKeyGenerateCommand(ui, trellis)

	code := keyGenerateCommand.Run([]string{"--type", "ecdsa", "--bits", "521", "--path", tmpDir, "--no-github"})

	if code != 0 {
		t.Errorf("expected code %d to be %d", code, 0)
	}

	publicKey, err := os.ReadFile(filepath.Join(trellis.Path, "public_keys", "trellis_example_com_ecdsa.pub"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(string(publicKey), "ecdsa-sha2-nistp521 ") {
		t.Errorf("expected public key to start with %q, got %q", "ecdsa-sha2-nistp521 ", string(publicKey))
	}
}

func TestSSHKeyTypeDefaultBitsAreValid(t *testing.T) {
	for _, keyType := range sshKeyTypes {
		t.Run(keyType.name, func(t *testing.T) {
			bits, err := keyType.resolveBits("", false)
			if err != nil {
				t.Fatal(err)
			}

			if keyType.sizes == nil {
				return
			}

			if _, err := keyType.resolveBits(strconv.Itoa(bits), true); err != nil {
				t.Errorf("expected default size %d to be valid: %v", bits, err)
			}
		})
	}
}

func TestKeyGenerateHelpHasNoPlaceholders(t *testing.T) {
	keyGenerateCommand := NewKeyGenerateCommand(cli.NewMockUi(), trellis.NewMockTrellis(false))

	if strings.Contains(keyGenerateCommand.Help(), "{{") {
		t.Errorf("expected help %q not to contain unreplaced placeholders", keyGenerateCommand.Help())
	}
}

func TestKeyGenerateHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	switch os.Args[3] {
	case "ssh-keyscan":
		switch os.Args[len(os.Args)-1] {
		case "good_host":
			// return fake hash for a good host
			host := "|1|5XBUprxMy6abCgLQkQ0= ssh-ed25519 AAAAC3NzaC1lZYqEOf"
			fmt.Fprint(os.Stdout, host)
			os.Exit(0)
		case "bad_host":
			// simulate error for a bad host
			os.Exit(1)
		}
	case "ssh-keygen":
		tmpDir := os.Getenv("GO_TEST_HELPER_TMP_PATH")
		keygenArgs := os.Args[4:]

		argsPath := filepath.Join(tmpDir, "ssh-keygen-args")
		if err := os.WriteFile(argsPath, []byte(strings.Join(keygenArgs, "\x00")), 0644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

		path := keygenArgs[slices.Index(keygenArgs, "-f")+1]
		_, _ = os.OpenFile(path+".pub", os.O_CREATE, 0644)
		_, _ = os.OpenFile(path, os.O_CREATE, 0644)
		os.Exit(0)
	case "gh":
		// make all gh commands succeed. No output needed
		os.Exit(0)
	default:
		t.Fatalf("unexpected command %s", os.Args[3])
	}
}
