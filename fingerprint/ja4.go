package fingerprint

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func ja4a(tls *TLSDetails) string {
	return ja4aWithProto(tls, "t") // default to TCP
}

func ja4aWithProto(tls *TLSDetails, proto string) string {
	// proto: "t" for TCP, "q" for Quic

	tlsVersionMapping := map[string]string{
		"769": "10", // TLS 1.0
		"770": "11", // TLS 1.1
		"771": "12", // TLS 1.2
		"772": "13", // TLS 1.3
	}

	httpVersionMapping := map[string]string{
		"2":   "h2", // HTTP/2
		"1.1": "h1", // HTTP/1
		"1.0": "h1", // HTTP/1
		"0.9": "h1", // HTTP/1
		"3":   "h3", // HTTP/3
	}

	tlsVersion := getOrReturnOG(tls.NegotiatedVersion, tlsVersionMapping)

	sniMode := "d" // IP: i, domain: d
	numSuites := len(strings.Split(strings.Split(tls.JA3, ",")[1], "-"))
	numExtensions := len(strings.Split(strings.Split(tls.JA3, ",")[2], "-"))
	firstALPN := getOrReturnOG(strings.Split(strings.Split(tls.PeetPrint, "|")[1], "-")[0], httpVersionMapping)

	return fmt.Sprintf("%v%v%v%v%v%v", proto, tlsVersion, sniMode, numSuites, numExtensions, firstALPN)
}

func ja4b_r(tls *TLSDetails) string {
	suites := strings.Split(strings.Split(tls.JA3, ",")[1], "-")
	parsed := ToHexAll(suites, false, true)
	// fmt.Println("ja4b:", strings.Join(parsed, ","))
	return strings.Join(parsed, ",")
}

func ja4b(tls *TLSDetails) string {
	result := ja4b_r(tls)
	return SHA256trunc(result)
}

func ja4c_r(tls *TLSDetails) string {
	// Get extensions and signature algorithms
	extensions := strings.Split(strings.Split(tls.JA3, ",")[2], "-")
	sigAlgs := strings.Split(strings.Split(tls.PeetPrint, "|")[3], "-")

	// Convert extensions to hex, filter GREASE and padding, and sort
	parsedExt := []string{}
	for _, ext := range extensions {
		num, _ := strconv.Atoi(ext)
		hexStr := fmt.Sprintf("%04x", num)
		// Skip if it's a GREASE value or padding extension
		if IsGrease("0x"+strings.ToUpper(hexStr)) || hexStr == "0010" || hexStr == "0000" || hexStr == "0015" {
			continue
		}
		parsedExt = append(parsedExt, hexStr)
	}
	sort.Strings(parsedExt)

	// Convert signature algorithms to hex
	parsedAlg := []string{}
	for _, alg := range sigAlgs {
		if alg == "GREASE" {
			continue
		}
		num, _ := strconv.Atoi(alg)
		hexStr := fmt.Sprintf("%04x", num)
		parsedAlg = append(parsedAlg, hexStr)
	}

	// Join the results
	parsed := strings.Join(parsedExt, ",") + "_" + strings.Join(parsedAlg, ",")
	return parsed
}

func ja4c(tls *TLSDetails) string {
	result := ja4c_r(tls)
	return SHA256trunc(result)
}

func CalculateJa4(tls *TLSDetails) string {
	return ja4a(tls) + "_" + ja4b(tls) + "_" + ja4c(tls)
}

func CalculateJa4_r(tls *TLSDetails) string {
	return ja4a(tls) + "_" + ja4b_r(tls) + "_" + ja4c_r(tls)
}

// CalculateJa4QUIC calculates JA4 fingerprint for Quic/HTTP3 connections
func CalculateJa4QUIC(tls *TLSDetails) string {
	return ja4aWithProto(tls, "q") + "_" + ja4b(tls) + "_" + ja4c(tls)
}

// CalculateJa4QUIC_r calculates JA4_r fingerprint for Quic/HTTP3 connections
func CalculateJa4QUIC_r(tls *TLSDetails) string {
	return ja4aWithProto(tls, "q") + "_" + ja4b_r(tls) + "_" + ja4c_r(tls)
}
