package main

import "testing"

func TestParseTable(t *testing.T) {
	for _, data := range []string{
		`{}`,
		`{"syscalls":[{"nr":0}]}`,
		`{"syscalls":[{"name":"read"}]}`,
		`{"syscalls":[{"nr":0,"name":"read"},{"nr":0,"name":"write"}]}`,
	} {
		if _, err := parseTable([]byte(data)); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	calls, err := parseTable([]byte(`{"syscalls":[{"nr":0,"name":"read","arg0":"unsigned int fd","arg1":null}]}`))
	if err != nil || len(calls) != 1 || calls[0].nr != 0 || calls[0].args != [6]string{"fd"} {
		t.Fatalf("syscall zero: %v, %v", calls, err)
	}
}
