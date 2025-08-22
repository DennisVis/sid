package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"
)

const (
	encodeFlagName = "encode"
	decodeFlagName = "decode"
)

func getInput(cmd *cli.Command) (string, error) {
	input := cmd.Args().First()

	// If no argument is provided or if the argument is "-", try reading from stdin.
	if input == "" || input == "-" {
		// Check if stdin is being piped (not a character device like a terminal).
		stat, _ := os.Stdin.Stat()
		if (stat.Mode() & os.ModeCharDevice) == 0 {
			bytes, err := io.ReadAll(os.Stdin)
			if err != nil {
				return "", fmt.Errorf("failed to read from stdin: %w", err)
			}

			return strings.TrimSpace(string(bytes)), nil
		}
	}
	if input == "" {
		return "", fmt.Errorf(
			"no input provided. Please provide a SID as an argument, or pipe it to stdin using '-' as an argument",
		)
	}

	return input, nil
}

func encode(sidS string) (string, error) {
	parts := strings.Split(sidS, "-")
	if len(parts) < 4 {
		return "", fmt.Errorf("invalid SID string: expected at least 3 parts, got %d", len(parts))
	}

	// Revision: 1 byte.
	revision, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return "", fmt.Errorf("invalid SID revision: %w", err)
	}
	sidBts := []byte{byte(revision)}

	// SubAuthority Count: 1 byte.
	subAuthorityCount := len(parts) - 3
	if subAuthorityCount > 255 {
		return "", fmt.Errorf("too many sub-authorities: %d, max is 255", subAuthorityCount)
	}
	sidBts = append(sidBts, byte(subAuthorityCount))

	// Identifier Authority: 6 bytes, big-endian.
	n, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return "", fmt.Errorf("invalid SID identifier authority: %w", err)
	}
	identifierAuthority := make([]byte, 8)
	binary.BigEndian.PutUint64(identifierAuthority, n)
	sidBts = append(sidBts, identifierAuthority[2:]...)

	// SubAuthorities: 4 bytes each, little endian.
	for i := 3; i < len(parts); i++ {
		subAuthorityCount++

		n, err := strconv.ParseUint(parts[i], 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid SID sub-authority: %w", err)
		}
		subAuthority := make([]byte, 4)
		binary.LittleEndian.PutUint32(subAuthority, uint32(n))
		sidBts = append(sidBts, subAuthority...)
	}

	sidB64 := base64.StdEncoding.EncodeToString(sidBts)

	return sidB64, nil
}

func decode(sidB64 string) (string, error) {
	bts, err := base64.StdEncoding.DecodeString(sidB64)
	if err != nil {
		return "", fmt.Errorf("invalid SID encoding: %w", err)
	}
	if len(bts) < 8 {
		return "", fmt.Errorf("invalid SID bytes length: expected at least 8, got %d", len(bts))
	}

	revision := bts[0]
	subAuthCount := int(bts[1])

	// Identifier Authority: 6 bytes big-endian.
	identifierAuthority := binary.BigEndian.Uint64(append([]byte{0, 0}, bts[2:8]...))

	sidS := fmt.Sprintf("S-%d-%d", revision, identifierAuthority)

	// SubAuthorities: 4 bytes each, little endian.
	for i := range subAuthCount {
		start := 8 + i*4
		if start+4 > len(bts) {
			break
		}
		subAuth := binary.LittleEndian.Uint32(bts[start : start+4])
		sidS += fmt.Sprintf("-%d", subAuth)
	}

	return sidS, nil
}

func main() {
	cmd := &cli.Command{
		Name:  "sid",
		Usage: "A tool for transforming SID values.",
		MutuallyExclusiveFlags: []cli.MutuallyExclusiveFlags{
			{
				Required: true,
				Flags: [][]cli.Flag{
					{
						&cli.BoolFlag{
							Name:    encodeFlagName,
							Aliases: []string{"e"},
							Usage:   "encode a SID in string form into its binary representation",
						},
					},
					{
						&cli.BoolFlag{
							Name:    decodeFlagName,
							Aliases: []string{"d"},
							Usage:   "decode a SID in binary, base64 encoded form into its string representation",
						},
					},
				},
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			sidInput, err := getInput(cmd)
			if err != nil {
				return err
			}

			switch {
			case cmd.Bool(encodeFlagName):
				sidB64, err := encode(sidInput)
				if err != nil {
					return fmt.Errorf("failed to decode: %w", err)
				}

				fmt.Println(sidB64)

				return nil
			case cmd.Bool(decodeFlagName):
				sidS, err := decode(sidInput)
				if err != nil {
					return fmt.Errorf("failed to decode: %w", err)
				}

				fmt.Println(sidS)

				return nil
			default:
				return fmt.Errorf("missing flag")
			}
		},
	}
	if err := cmd.Run(context.Background(), os.Args); err != nil {
		fmt.Println(err)
	}
}
