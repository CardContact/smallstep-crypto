package schsmkms

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/CardContact/sc-hsm-cloud-service-go-client"
	"go.step.sm/crypto/kms/apiv1"
	"go.step.sm/crypto/kms/uri"
)

const Scheme = "schsmkms"

type SmartCardHSMKMS struct {
	client *openapi.APIClient
}

func New(_ context.Context, opts apiv1.Options) (*SmartCardHSMKMS, error) {
	var serviceURL string
	var caCertPath string
	var clientCertPath string
	var clientKeyPath string

	if opts.URI != "" {
		u, err := url.Parse(opts.URI)
		if err == nil {
			serviceURL = u.Query().Get("url")
			caCertPath = u.Query().Get("ca-cert")
			clientCertPath = u.Query().Get("cert")
			clientKeyPath = u.Query().Get("key")
		}
	}

	if serviceURL == "" {
		return nil, fmt.Errorf("schsmkms: 'uri' must contain the url of the sc-hsm-cloud-service e.g. '?url=https://localhost:8443/se/api'")
	}

	cfg := openapi.NewConfiguration()
	cfg.Servers = openapi.ServerConfigurations{
		{
			URL:         serviceURL,
			Description: "URL of the SmartCard-HSM Cloud Service",
		},
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	if caCertPath != "" {
		caCert, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("schsmkms: Loading ca certificate failed: %w", err)
		}
		caCertPool := x509.NewCertPool()
		caCertPool.AppendCertsFromPEM(caCert)
		tlsConfig.RootCAs = caCertPool
	}

	if clientCertPath != "" && clientKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("schsmkms: Loading client key pair failed: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}
	httpClient := &http.Client{
		Transport: transport,
	}

	cfg.HTTPClient = httpClient

	apiClient := openapi.NewAPIClient(cfg)

	return &SmartCardHSMKMS{apiClient}, nil
}

func init() {
	apiv1.Register(apiv1.Type("schsmkms"), func(ctx context.Context, opts apiv1.Options) (apiv1.KeyManager, error) {
		return New(ctx, opts)
	})
}

func (k *SmartCardHSMKMS) Close() error {
	return nil
}

func (k *SmartCardHSMKMS) GetPublicKey(req *apiv1.GetPublicKeyRequest) (crypto.PublicKey, error) {
	ctx := context.Background()

	key, httpRsp, err := k.client.DefaultAPI.GetKey(ctx, req.Name).Execute()

	if httpRsp.StatusCode == 404 {
		return nil, fmt.Errorf("schsmkms: no key found for name %s", req.Name)
	}

	if err != nil {
		return nil, fmt.Errorf("schsmkms: Retrieving a key list failed: %w", err)
	}
	defer httpRsp.Body.Close()

	if key == nil {
		return nil, fmt.Errorf("schsmkms: no key found for name %s", req.Name)
	}

	derBytes, err := base64.StdEncoding.DecodeString(*key.Pubkey)
	if err != nil {
		return nil, fmt.Errorf("schsmkms: Decoding public key failed: %w", err)
	}

	pubKey, err := x509.ParsePKIXPublicKey(derBytes)

	if err != nil {
		return nil, fmt.Errorf("schsmkms: Parsing public key failed: %w", err)
	}

	return pubKey, nil
}

func (k *SmartCardHSMKMS) CreateKey(req *apiv1.CreateKeyRequest) (*apiv1.CreateKeyResponse, error) {
	fmt.Println("[SmartCardHSMKMS-DEBUG] not implemented")
	return &apiv1.CreateKeyResponse{}, nil
}

func (k *SmartCardHSMKMS) CreateSigner(req *apiv1.CreateSignerRequest) (crypto.Signer, error) {
	if req.SigningKey == "" {
		return nil, fmt.Errorf("schsmkms: signingKey must not be empty")
	}
	return openapi.NewSigner(k.client, req.SigningKey)
}

func (k *SmartCardHSMKMS) SearchKeys(req *apiv1.SearchKeysRequest) (*apiv1.SearchKeysResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("schsmkms: search request cannot be nil")
	}

	filter, err := parseKeyFilter(req.Query)
	if err != nil {
		return nil, fmt.Errorf("schsmkms: failed parsing query: %w", err)
	}

	ctx := context.Background()

	keys, httpRsp, err := k.client.DefaultAPI.GetKeyList(ctx).Execute()

	if httpRsp.StatusCode != 200 {
		return nil, fmt.Errorf("schsmkms: server responded with %v while trying to retrieve available keys", httpRsp.StatusCode)
	}

	if err != nil {
		return nil, fmt.Errorf("schsmkms: Retrieving a key list failed: %w", err)
	}
	defer httpRsp.Body.Close()

	results := make([]apiv1.SearchKeyResult, 0, len(keys))
	for _, key := range keys {
		if key.Type == openapi.KEYTYPE_AES {
			continue
		}
		if !keyMatches(key, filter) {
			continue
		}
		derBytes, err := base64.StdEncoding.DecodeString(*key.Pubkey)
		if err != nil {
			return nil, fmt.Errorf("schsmkms: Decoding public key failed: %w", err)
		}

		pubKey, err := x509.ParsePKIXPublicKey(derBytes)
		if err != nil {
			// Skip keys with curves Go's x509 cannot parse (e.g. brainpool, secp256k1).
			continue
		}

		results = append(results, apiv1.SearchKeyResult{
			Name:      key.Id,
			PublicKey: pubKey,
			CreateSignerRequest: apiv1.CreateSignerRequest{
				SigningKey: key.Id,
			},
		})
	}

	return &apiv1.SearchKeysResponse{
		Results: results,
	}, nil
}

func parseKeyFilter(query string) (url.Values, error) {
	if strings.TrimSpace(query) == "" {
		return nil, nil
	}
	raw := query
	if !uri.HasScheme(Scheme, query) {
		raw = Scheme + ":" + query
	}
	u, err := uri.ParseWithScheme(Scheme, raw)
	if err != nil {
		return nil, err
	}
	return u.Values, nil
}

func keyMatches(key openapi.Key, filter url.Values) bool {
	if len(filter) == 0 {
		return true
	}
	if v := filter.Get("id"); v != "" && key.Id != v {
		return false
	}
	if v := filter.Get("label"); v != "" && key.Label != v {
		return false
	}
	if v := filter.Get("type"); v != "" && !strings.EqualFold(string(key.Type), v) {
		return false
	}
	if v := filter.Get("size"); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || key.Size != int32(n) {
			return false
		}
	}
	if v := firstNonEmpty(filter, "keyDomain", "key-domain"); v != "" {
		if key.KeyDomain == nil || *key.KeyDomain != v {
			return false
		}
	}
	if v := firstNonEmpty(filter, "algorithm", "algorithms"); v != "" {
		if !containsAlgorithm(key.Algorithms, v) {
			return false
		}
	}
	if v := firstNonEmpty(filter, "hsm", "hsms"); v != "" {
		if !containsString(key.Hsms, v) {
			return false
		}
	}
	return true
}

func firstNonEmpty(values url.Values, keys ...string) string {
	for _, k := range keys {
		if v := values.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func containsAlgorithm(algs []openapi.KeyAlgorithm, want string) bool {
	for _, a := range algs {
		if strings.EqualFold(string(a), want) {
			return true
		}
	}
	return false
}

func containsString(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
