package main

import (
	"log"
	"os"

	"github.com/ne-bknn/nailed/ra/internal/config"
)

func main() {
	example, reference, err := config.GeneratedDocs()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll("docs", 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("contrib/config.example.yaml", example, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("docs/config.md", reference, 0o644); err != nil {
		log.Fatal(err)
	}
}
