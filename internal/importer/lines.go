package importer

import (
	"bufio"
	"fmt"
	"io"
)

// readLine reads a line from br with a byte limit, enforcing MaxLineBytes.
// Review F1: bufio.Reader.ReadString grows unbounded, defeating the limit.
// This helper bounds accumulation and returns an error if the line exceeds it.
func readLine(br *bufio.Reader, limit int64) (string, error) {
	if limit <= 0 {
		limit = 1 << 20
	}
	line := make([]byte, 0, min64(limit, 4096))
	single := make([]byte, 1)
	for {
		n, err := br.Read(single)
		if n > 0 {
			if single[0] == '\n' {
				return string(line), nil
			}
			if int64(len(line)) >= limit {
				return "", fmt.Errorf("line exceeds %d bytes", limit)
			}
			line = append(line, single[0])
		}
		if err != nil {
			if err == io.EOF {
				if len(line) > 0 {
					return string(line), nil
				}
				return "", io.EOF
			}
			return "", err
		}
	}
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
