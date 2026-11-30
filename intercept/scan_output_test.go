package intercept

import (
	"encoding/json"
	"testing"
)

func TestUnstructuredScan(t *testing.T) {
	cases := []struct {
		cmd     string
		scanner string // "" when the call is not reported
	}{
		// nmap
		{"nmap -sV 10.0.0.1", "nmap"},
		{"nmap -sV -oX out.xml 10.0.0.1", ""},
		{"nmap -sV -oXout.xml 10.0.0.1", ""},
		{"nmap -sV -oA scan 10.0.0.1 >/dev/null", ""},
		{`nmap -oX "$OUT" 10.0.0.1`, ""},
		{"nmap -oX - 10.0.0.1", "nmap"},
		{"nmap -oN out.txt 10.0.0.1", "nmap"},
		{"nmap --version", ""},
		{"/usr/bin/nmap -p 80 x.example", "nmap"},
		{"sudo nmap -sS 10.0.0.1", "nmap"},
		{"timeout 600 nmap -p- 10.0.0.1 | tail", "nmap"},
		{`bash -c "nmap 10.0.0.1"`, "nmap"},
		{"cat hosts | xargs -n1 nmap -p 443", "nmap"},
		{"echo nmap is not run here", ""},
		// nuclei
		{"nuclei -u https://x.example", "nuclei"},
		{"nuclei -u https://x.example -o out.txt", "nuclei"},
		{"nuclei -u https://x.example -jsonl -o out.jsonl", ""},
		{"nuclei -u https://x.example --jsonl --output=out.jsonl", ""},
		{"nuclei -u https://x.example -j -o out.jsonl -silent", ""},
		{"nuclei -u https://x.example -jle out.jsonl", ""},
		{"nuclei -u https://x.example -jsonl", "nuclei"},
		{"nuclei -tl", ""},
		{"nuclei -version", ""},
		// httpx
		{"httpx -l hosts.txt", "httpx"},
		{"httpx -l hosts.txt -json -o out.jsonl", ""},
		{"httpx -l hosts.txt -json -o -", "httpx"},
		// ffuf
		{"ffuf -u https://x.example/FUZZ -w words", "ffuf"},
		{"ffuf -u https://x.example/FUZZ -w words -o out.json", ""},
		{"ffuf -u https://x.example/FUZZ -w words -of json -o out.json", ""},
		{"ffuf -u https://x.example/FUZZ -w words -of csv -o out.csv", "ffuf"},
		// several commands: the unstructured one is reported
		{"nmap -oX a.xml 10.0.0.1 && nuclei -u https://x.example", "nuclei"},
		// unparsable command: not reported
		{"nmap 'unterminated", ""},
	}
	for _, c := range cases {
		in, _ := json.Marshal(map[string]string{"command": c.cmd})
		m, ok := UnstructuredScan("Bash", in)
		if got := map[bool]string{true: m.Scanner}[ok]; got != c.scanner {
			t.Errorf("%q: reported %q, want %q", c.cmd, got, c.scanner)
		}
	}
}

func TestUnstructuredScanTools(t *testing.T) {
	in, _ := json.Marshal(map[string]string{"text": "nmap 10.0.0.1\n"})
	if _, ok := UnstructuredScan("shell_send", in); !ok {
		t.Error("shell_send text not checked")
	}
	in, _ = json.Marshal(map[string]string{"command": "nmap 10.0.0.1"})
	if _, ok := UnstructuredScan("shell_open", in); !ok {
		t.Error("shell_open command not checked")
	}
	if _, ok := UnstructuredScan("Read", in); ok {
		t.Error("non-shell tool reported")
	}
	if m, _ := UnstructuredScan("Bash", in); m.Format != "nmap-xml" {
		t.Errorf("format = %q", m.Format)
	}
}
