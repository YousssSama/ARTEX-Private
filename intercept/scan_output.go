package intercept

import (
	"encoding/json"
	"path"
	"strings"
)

// Structured scanner output. The scanners ingest_scan_output parses (nmap,
// nuclei, httpx, ffuf) must write their result to a file in the format the
// parser reads, so the result reaches the model through the deterministic
// parser and not as the scanner's raw text. UnstructuredScan finds, in a shell
// command, a scanner run that writes no such file.

// ScanOutputMiss is a scanner run that writes no structured output file:
// the scanner, the ingest_scan_output format and the flags it lacks.
type ScanOutputMiss struct {
	Scanner, Format, Flags string
}

// scanOutputSpecs maps a scanner to what its structured output needs.
var scanOutputSpecs = map[string]struct {
	format, flags string
	// info: the flags of a run that scans nothing (version, help, updates).
	info map[string]bool
	// structured reports whether the normalized flags write the file.
	structured func(flags []scanFlag) bool
}{
	"nmap": {
		format: "nmap-xml", flags: "-oX <file>.xml (or -oA <base>)",
		info: strSet("V", "version", "h", "help", "iflist", "script-help", "script-updatedb"),
		structured: func(fs []scanFlag) bool {
			for _, f := range fs {
				switch {
				// -oXfile and -oX file are both accepted; -oX - writes the XML to stdout.
				case f.name == "oX" || f.name == "oA":
					if f.val != "" && f.val != "-" {
						return true
					}
				case strings.HasPrefix(f.name, "oX") || strings.HasPrefix(f.name, "oA"):
					if f.name[2:] != "-" {
						return true
					}
				}
			}
			return false
		},
	},
	"nuclei": {
		format: "nuclei-jsonl", flags: "-jsonl -o <file>.jsonl (or -jsonl-export <file>.jsonl)",
		info: strSet("version", "h", "help", "tl", "tgl", "td", "list-templates", "update", "up", "ut", "update-templates", "hm", "health-check"),
		structured: func(fs []scanFlag) bool {
			return hasFile(fs, "jle", "jsonl-export") || hasFlag(fs, "j", "jsonl") && hasFile(fs, "o", "output")
		},
	},
	"httpx": {
		format: "httpx-jsonl", flags: "-json -o <file>.jsonl",
		info: strSet("version", "h", "help", "up", "update", "hc", "health-check"),
		structured: func(fs []scanFlag) bool {
			return hasFlag(fs, "j", "json") && hasFile(fs, "o", "output")
		},
	},
	"ffuf": {
		// ffuf writes JSON to -o by default; -of with any other format does not.
		format: "ffuf-json", flags: "-of json -o <file>.json",
		info: strSet("V", "version", "h", "help"),
		structured: func(fs []scanFlag) bool {
			for _, f := range fs {
				if f.name == "of" && f.val != "json" {
					return false
				}
			}
			return hasFile(fs, "o")
		},
	},
}

// scanFlag is one option of a scanner run: its name without the leading
// dashes, and the word after it (or after "=") as a possible value. val is ""
// when that word is not literal or is another option.
type scanFlag struct{ name, val string }

func hasFlag(fs []scanFlag, names ...string) bool {
	for _, f := range fs {
		for _, n := range names {
			if f.name == n {
				return true
			}
		}
	}
	return false
}

// hasFile reports whether one of names is given a file other than stdout.
func hasFile(fs []scanFlag, names ...string) bool {
	for _, f := range fs {
		for _, n := range names {
			if f.name == n && f.val != "" && f.val != "-" && f.val != "/dev/stdout" {
				return true
			}
		}
	}
	return false
}

// scanFlags reads the options of a scanner's arguments. A value given through
// an expansion (-o "$OUT") is accepted as a file: its text is unknown, not
// missing. The value of an option is read whether or not the option takes one;
// the specs only look at the options that do.
func scanFlags(args []callWord) []scanFlag {
	var out []scanFlag
	for i, a := range args {
		if !a.Literal || !strings.HasPrefix(a.Value, "-") || a.Value == "-" || a.Value == "--" {
			continue
		}
		name := strings.TrimLeft(a.Value, "-")
		f := scanFlag{name: name}
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			f.name, f.val = name[:eq], name[eq+1:]
		} else if i+1 < len(args) {
			next := args[i+1]
			switch {
			case !next.Literal:
				f.val = "$"
			case !strings.HasPrefix(next.Value, "-") || next.Value == "-":
				f.val = next.Value
			}
		}
		out = append(out, f)
	}
	return out
}

// scanMiss returns the miss of one executed command, if it is a scanner run
// that writes no structured output file.
func scanMiss(argv []callWord) (ScanOutputMiss, bool) {
	if len(argv) == 0 || !argv[0].Literal {
		return ScanOutputMiss{}, false
	}
	prog := path.Base(argv[0].Value)
	spec, ok := scanOutputSpecs[prog]
	if !ok {
		return ScanOutputMiss{}, false
	}
	fs := scanFlags(argv[1:])
	for _, f := range fs {
		if spec.info[f.name] {
			return ScanOutputMiss{}, false
		}
	}
	if spec.structured(fs) {
		return ScanOutputMiss{}, false
	}
	return ScanOutputMiss{Scanner: prog, Format: spec.format, Flags: spec.flags}, true
}

// UnstructuredScan reports the first scanner run of a shell tool call (Bash
// and shell_open's command, shell_send's text) that writes no structured
// output file. It walks the command as the deny rules do: compound commands,
// wrappers (sudo, timeout, xargs, ...), eval and sh -c payloads. A command
// that does not parse is not reported.
func UnstructuredScan(toolName string, input []byte) (ScanOutputMiss, bool) {
	var in struct {
		Command string `json:"command"`
		Text    string `json:"text"`
	}
	if json.Unmarshal(input, &in) != nil {
		return ScanOutputMiss{}, false
	}
	cmd := ""
	switch toolName {
	case "Bash", "shell_open":
		cmd = in.Command
	case "shell_send":
		cmd = in.Text
	}
	if strings.TrimSpace(cmd) == "" {
		return ScanOutputMiss{}, false
	}
	var miss ScanOutputMiss
	found := bashCommandMatchesArgv(func(argv []callWord) bool {
		m, ok := scanMiss(argv)
		if ok {
			miss = m
		}
		return ok
	}, cmd, 0)
	return miss, found
}
