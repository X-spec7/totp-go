package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

func generateTOTP(secret string) string {
	timeStep := int64(30)
	counter := time.Now().Unix() / timeStep

	// Convert counter to byte array
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))

	// HMAC-SHA512
	h := hmac.New(sha512.New, []byte(secret))
	h.Write(buf[:])
	hash := h.Sum(nil)

	// Dynamic truncation
	offset := hash[len(hash)-1] & 0x0F
	code := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7FFFFFFF

	// 10-digit TOTP
	otp := uint64(code) % 10000000000

	return fmt.Sprintf("%010d", otp)
}

func main() {
	userid := "mercury.spec77@gmail.com"
	secret := userid + "HENNGECHALLENGE004"

	totp := generateTOTP(secret)
	fmt.Println("TOTP:", totp)

	// Build Basic Authorization header: base64("userid:totp")
	credentials := fmt.Sprintf("%s:%s", userid, totp)
	encoded := base64.StdEncoding.EncodeToString([]byte(credentials))
	authHeader := "Basic " + encoded
	fmt.Println("Authorization header:", authHeader)

	// Example JSON payload (make sure contact_email matches userid)
	payload := map[string]string{
		"github_url":        "https://gist.github.com/X-spec7/c3dbbcc12d5e1236a071b98695fd4b4c",
		"contact_email":     userid,
		"solution_language": "golang",
	}

	body, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}

	req, err := http.NewRequest("POST", "https://api.challenge.hennge.com/challenges/backend-recursion/004", bytes.NewReader(body))
	if err != nil {
		panic(err)
	}

	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		panic(err)
	}

	fmt.Println("Response status:", resp.Status)
	fmt.Println("Response body:", string(respBody))
}
