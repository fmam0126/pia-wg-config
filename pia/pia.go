package pia

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pkg/errors"
)

const (
	piaRequestTimeout      = 30 * time.Second
	wireguardServerTimeout = 5 * time.Second
)

type PIAWgClient interface {
	GetToken() (string, error)
	AddKey(token, publickey string) (AddKeyResult, error)
}

type Region string
type ServerList map[Region][]Server

type PIAClient struct {
	region           string
	wireguardServers ServerList
	username         string
	password         string
	verbose          bool
	portForwarding   bool
}

type piaServerList struct {
	Regions []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Country     string `json:"country"`
		AutoRegion  bool   `json:"auto_region"`
		DNS         string `json:"dns"`
		PortForward bool   `json:"port_forward"`
		Geo         bool   `json:"geo"`
		Servers     struct {
			Wg []Server `json:"wg"`
		} `json:"servers"`
	} `json:"regions"`
}

type AddKeyResult struct {
	Status           string   `json:"status"`
	ServerKey        string   `json:"server_key"`
	ServerPort       int      `json:"server_port"`
	ServerIP         string   `json:"server_ip"`
	ServerVip        string   `json:"server_vip"`
	PeerIP           string   `json:"peer_ip"`
	PeerPubkey       string   `json:"peer_pubkey"`
	DNSServers       []string `json:"dns_servers"`
	ServerCommonName string   `json:"-"`
}

type Server struct {
	Cn string
	IP string
}

// NewPIAClient creates a new PIA client for with the list of servers populated
func NewPIAClient(username, password, region string, verbose bool, portForwarding bool) (*PIAClient, error) {
	piaClient := PIAClient{
		username:       username,
		password:       password,
		region:         region,
		verbose:        verbose,
		portForwarding: portForwarding,
	}

	// Get list of servers
	serverList, err := piaClient.getServerList()
	if err != nil {
		return nil, err
	}

	piaClient.wireguardServers, err = piaClient.generateWireguardServerList(serverList)
	if err != nil {
		return nil, err
	}

	return &piaClient, nil
}

// GetToken authenticates against PIA's central API.
func (p *PIAClient) GetToken() (string, error) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("username", p.username); err != nil {
		return "", errors.Wrap(err, "error encoding username")
	}
	if err := form.WriteField("password", p.password); err != nil {
		return "", errors.Wrap(err, "error encoding password")
	}
	if err := form.Close(); err != nil {
		return "", errors.Wrap(err, "error encoding token request")
	}

	req, err := http.NewRequest(http.MethodPost, "https://www.privateinternetaccess.com/api/client/v2/token", &body)
	if err != nil {
		return "", errors.Wrap(err, "error creating token request")
	}
	req.Header.Set("Content-Type", form.FormDataContentType())

	client := &http.Client{
		Timeout: piaRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.Wrap(err, "error executing request")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("PIA token request failed with HTTP status %d", resp.StatusCode)
	}

	// Parse response
	var tokenResp struct {
		Token string `json:"token"`
	}

	err = json.NewDecoder(resp.Body).Decode(&tokenResp)
	if err != nil {
		return "", errors.Wrap(err, "error decoding token response")
	}

	if tokenResp.Token == "" {
		return "", errors.New("PIA token response did not contain a token")
	}

	return tokenResp.Token, nil
}

// AddKey registers the public key with an available WireGuard server in the selected region.
func (p *PIAClient) AddKey(token, publickey string) (AddKeyResult, error) {
	servers := p.wireguardServers[Region(p.region)]
	if len(servers) == 0 {
		return AddKeyResult{}, fmt.Errorf("no WireGuard servers available for region %q", p.region)
	}

	if p.verbose {
		log.Print("Downloading PIA CA certificate")
	}
	roots, err := downloadPIACertificate()
	if err != nil {
		return AddKeyResult{}, errors.Wrap(err, "error downloading PIA CA certificate")
	}

	query := url.Values{"pt": {token}, "pubkey": {publickey}}.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), piaRequestTimeout)
	defer cancel()

	var lastErr error
	for _, server := range servers {
		if ctx.Err() != nil {
			break
		}
		if p.verbose {
			log.Printf("Registering WireGuard key with %s (%s) in %s", server.Cn, server.IP, p.region)
		}

		result, err := addKeyToServer(ctx, server, roots, query)
		if err == nil {
			result.ServerCommonName = server.Cn
			return result, nil
		}
		lastErr = fmt.Errorf("%s (%s): %w", server.Cn, server.IP, err)
		if p.verbose {
			log.Printf("WireGuard key registration failed: %v", lastErr)
		}
	}
	if ctx.Err() != nil {
		return AddKeyResult{}, fmt.Errorf("WireGuard key registration timed out in region %q (last attempt: %v): %w", p.region, lastErr, ctx.Err())
	}
	return AddKeyResult{}, fmt.Errorf("WireGuard key registration failed in region %q: %w", p.region, lastErr)
}

// getSeverList returns a list of servers from the PIA API
func (p *PIAClient) getServerList() (piaServerList, error) {
	var serverList piaServerList

	client := &http.Client{Timeout: piaRequestTimeout}
	resp, err := client.Get("https://serverlist.piaservers.net/vpninfo/servers/v6")
	if err != nil {
		return piaServerList{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return piaServerList{}, fmt.Errorf("PIA server list request failed with HTTP status %d", resp.StatusCode)
	}

	// Strip the base64 garbage
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return piaServerList{}, err
	}
	respString := string(respBytes)
	lastBracketInd := strings.LastIndex(respString, "}")
	safeJSON := respString[:lastBracketInd+1]

	// Parse the JSON
	err = json.Unmarshal([]byte(safeJSON), &serverList)
	if err != nil {
		return piaServerList{}, err
	}

	// Return list of servers
	return serverList, nil
}

// generateWireguardServerList
func (p *PIAClient) generateWireguardServerList(list piaServerList) (ServerList, error) {
	servers := ServerList{}

	for _, r := range list.Regions {
		if p.portForwarding && !r.PortForward {
			continue
		}

		region := Region(r.ID)
		servers[region] = append(servers[region], r.Servers.Wg...)
	}

	if len(servers[Region(p.region)]) == 0 {
		if p.portForwarding {
			return nil, errors.New("No servers found for region: " + p.region + " with port forwarding enabled")
		}

		return nil, errors.New("No servers found for region: " + p.region)
	}

	return servers, nil
}

func addKeyToServer(ctx context.Context, server Server, roots *x509.CertPool, query string) (AddKeyResult, error) {
	if net.ParseIP(server.IP) == nil {
		return AddKeyResult{}, errors.New("PIA server list contains an invalid IP address")
	}

	endpoint := url.URL{
		Scheme:   "https",
		Host:     net.JoinHostPort(server.Cn, "1337"),
		Path:     "/addKey",
		RawQuery: query,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return AddKeyResult{}, errors.New("could not create WireGuard key registration request")
	}

	// Dial the advertised IP and verify TLS against the advertised server name.
	var dialer net.Dialer
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(server.IP, endpoint.Port()))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   wireguardServerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		// An HTTP client error includes the URL, which carries the token.
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		return AddKeyResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AddKeyResult{}, fmt.Errorf("addKey returned HTTP status %d", resp.StatusCode)
	}

	var result AddKeyResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return AddKeyResult{}, errors.Wrap(err, "error decoding addKey response")
	}
	if result.Status != "OK" {
		return AddKeyResult{}, errors.New("PIA rejected the WireGuard key registration")
	}
	if result.ServerKey == "" || result.ServerIP == "" || result.PeerIP == "" || len(result.DNSServers) == 0 {
		return AddKeyResult{}, errors.New("addKey response is missing WireGuard configuration details")
	}

	return result, nil
}

func downloadPIACertificate() (*x509.CertPool, error) {
	client := &http.Client{Timeout: piaRequestTimeout}
	resp, err := client.Get("https://raw.githubusercontent.com/pia-foss/desktop/master/daemon/res/ca/rsa_4096.crt")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PIA CA certificate request failed with HTTP status %d", resp.StatusCode)
	}

	cert, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return nil, errors.New("PIA CA certificate response contains no valid certificate")
	}

	return roots, nil
}
