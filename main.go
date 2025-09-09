// main executable.
package main

import (
	"os"

	"github.com/bluenviron/mediamtx/internal/core"
	"github.com/joho/godotenv"
)

func main() {
	godotenv.Load()

	s, ok := core.New(os.Args[1:])
	if !ok {
		os.Exit(1)
	}
	s.Wait()
}
