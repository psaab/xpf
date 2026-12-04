package fsatomic

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenRegularNoFollow_17287(t *testing.T) {
	dir := t.TempDir()

	t.Run("regular file succeeds", func(t *testing.T) {
		p := filepath.Join(dir, "ok.txt")
		if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, fi, err := OpenRegularNoFollow(p)
		if err != nil {
			t.Fatalf("OpenRegularNoFollow: %v", err)
		}
		defer f.Close()
		if !fi.Mode().IsRegular() || fi.Size() != 5 {
			t.Fatalf("fi = (%v, %d), want regular size 5", fi.Mode(), fi.Size())
		}
		got, err := io.ReadAll(f)
		if err != nil || string(got) != "hello" {
			t.Fatalf("read = (%q, %v), want (%q, nil)", got, err, "hello")
		}
	})

	t.Run("absent file returns os.ErrNotExist", func(t *testing.T) {
		f, fi, err := OpenRegularNoFollow(filepath.Join(dir, "missing.txt"))
		if !os.IsNotExist(err) || f != nil || fi != nil {
			t.Fatalf("got (%v, %v, %v), want (nil, nil, ErrNotExist)", f, fi, err)
		}
	})

	t.Run("symlink is refused", func(t *testing.T) {
		target := filepath.Join(dir, "target.txt")
		if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		f, fi, err := OpenRegularNoFollow(link)
		if err == nil || f != nil || fi != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("symlink must be refused: got (%v, %v, %v)", f, fi, err)
		}
	})

	t.Run("directory returns NotRegularFileError", func(t *testing.T) {
		sub := filepath.Join(dir, "subdir")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		f, fi, err := OpenRegularNoFollow(sub)
		var notReg *NotRegularFileError
		if !errors.As(err, &notReg) || f != nil || fi != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("dir got (%v, %v, %v), want *NotRegularFileError", f, fi, err)
		}
		if !notReg.Mode.IsDir() {
			t.Fatalf("notReg.Mode = %v, want IsDir", notReg.Mode)
		}
	})

	t.Run("FIFO is refused without blocking", func(t *testing.T) {
		fifo := filepath.Join(dir, "pipe")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		f, fi, err := OpenRegularNoFollow(fifo)
		var notReg *NotRegularFileError
		if !errors.As(err, &notReg) || f != nil || fi != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("FIFO got (%v, %v, %v), want *NotRegularFileError", f, fi, err)
		}
		if notReg.Mode&os.ModeNamedPipe == 0 {
			t.Fatalf("notReg.Mode = %v, want ModeNamedPipe", notReg.Mode)
		}
	})
}
