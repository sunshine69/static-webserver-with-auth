package main

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWT Claims structure
type Claims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

// Login page HTML template
var loginTemplate = template.Must(template.New("login").Parse(`
<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
</head>
<body>
    <h2>Login with JWT</h2>
    <form method="POST" action="{{ .loginPath }}">
        <label for="token">JWT Token:</label>
        <input type="text" id="token" name="token" required>
        <button type="submit">Login</button>
    </form>
</body>
</html>
`))

// blockedPathKind is the matching strategy for a blocked-path pattern.
type blockedPathKind string

const (
	blockedExt      blockedPathKind = "ext"
	blockedBasename blockedPathKind = "basename"
	blockedDir      blockedPathKind = "dir"
)

// blockedPathPattern is a single resolved pattern to apply to a request path.
type blockedPathPattern struct {
	kind  blockedPathKind
	value string
}

func printVersionBuildInfo() {
	fmt.Printf("Version: %s\nBuild time: %s\n", version, buildTime)
}

var (
	version   string // Will hold the version number
	buildTime string // Will hold the build time

	jwtSecret                           []byte
	signingMethod                       string
	rsaPubKey                           *rsa.PublicKey
	jwtParserOptionsLookup              map[string]jwt.ParserOption
	cookieName, authType, queryParamKey string
	secureCookie                        bool
	cookieLastDuration                  time.Duration

	// Path to the web root dir. This will be relative path to the current root; like ./static. The route path will be absolute like /static
	// and then be stripped off. This can be an absolute path though started with / but the route will be the same exactly absolute path
	// No slash / at the end
	webRoot                                                                  string
	publicRoot                                                               string
	loginPath                                                                string
	pathBase                                                                 string
	privateRoutePath, publicRoutePath, stripPrefixPrivate, stripPrefixPublic string
	sameSiteMode                                                             http.SameSite
	blockedPaths        []blockedPathPattern // resolved pattern list applied to the private route
	blockedPathsEnabled bool           // if true, apply blockedPaths to the private route
)

func initSameSite() {
	sameSiteStr := os.Getenv("SAME_SITE")
	if sameSiteStr == "" {
		sameSiteMode = http.SameSiteLaxMode // default
	} else {
		switch strings.ToLower(sameSiteStr) {
		case "strict":
			sameSiteMode = http.SameSiteStrictMode
		case "lax":
			sameSiteMode = http.SameSiteLaxMode
		case "none":
			sameSiteMode = http.SameSiteNoneMode
		default:
			sameSiteMode = http.SameSiteLaxMode
			log.Printf("[WARN] Invalid SAME_SITE value %q, defaulting to lax", sameSiteStr)
		}
	}
}

// applyBlockedPathPatterns parses BLOCKED_PATHS and populates the global
// blockedPaths slice. If disabled the slice stays nil (filter is a no-op).
func applyBlockedPathPatterns() {
	blockedPaths = nil
	if !blockedPathsEnabled {
		return
	}
	minimum := []blockedPathPattern{
		{blockedExt, ".git"},
		{blockedExt, ".pem"},
		{blockedExt, ".key"},
		{blockedExt, ".p12"},
		{blockedExt, ".pfx"},
		{blockedExt, ".keystore"},
		{blockedExt, ".keystore.jks"},
		{blockedBasename, ".env"},
		{blockedBasename, ".aws-credentials"},
		{blockedBasename, "id_rsa"},
		{blockedBasename, "id_dsa"},
		{blockedBasename, "id_ecdsa"},
		{blockedBasename, "id_ed25519"},
	}
	blockedPaths = append(blockedPaths, minimum...)
	custom := os.Getenv("BLOCKED_PATHS")
	if custom == "" {
		return
	}
	for _, entry := range strings.Split(custom, "\n") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, ":", 2)
		if len(parts) != 2 {
			log.Printf("[WARN] ignored malformed pattern %q", entry)
			continue
		}
		kind := blockedPathKind(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])
		if value == "" {
			log.Printf("[WARN] ignored %q with empty value", entry)
			continue
		}
		if kind == blockedExt && !strings.HasPrefix(value, ".") {
			value = "." + value
		}
		blockedPaths = append(blockedPaths, blockedPathPattern{kind: kind, value: value})
	}
}

// blockedPathsFilter blocks sensitive files before they are served by the
// private file server. The public route is never filtered. Matching is case-insensitive.
func blockedPathsFilter(patterns []blockedPathPattern, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(patterns) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		lower := strings.ToLower(r.URL.Path)
		components := strings.Split(lower, "/")
		for _, pat := range patterns {
			switch pat.kind {
			case blockedExt:
				if strings.HasSuffix(lower, pat.value) {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			case blockedBasename:
				for i := len(components) - 1; i >= 0; i-- {
					if components[i] == "" {
						continue
					}
					if components[i] == pat.value {
						http.Error(w, "Forbidden", http.StatusForbidden)
						return
					}
					break
				}
			case blockedDir:
				target := strings.TrimRight(pat.value, "/")
				if strings.HasPrefix(lower, target+"/") {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			default:
				log.Printf("[WARN] unknown kind %q", pat.kind)
			}
		}
		next.ServeHTTP(w, r)
	})
}
func ParseJWTToken(token string, claims *Claims) (parsedToken *jwt.Token, err error) {
	switch signingMethod {
	case "HS256":
		parsedToken, err = jwt.ParseWithClaims(token, claims, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return jwtSecret, nil
		}, jwtParserOptionsLookup[signingMethod])

	case "RS256":
		parsedToken, err = jwt.ParseWithClaims(token, claims, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return rsaPubKey, nil
		}, jwtParserOptionsLookup[signingMethod])
	}
	return
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")

		if os.Getenv("ENABLE_CSP_HEADER") != "" {
			w.Header().Set(
				"Content-Security-Policy",
				"default-src 'self'",
			)
		}
		next.ServeHTTP(w, r)
	})
}

// Handler for the login page
func loginPageHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := loginTemplate.Execute(w, map[string]interface{}{"loginPath": loginPath}); err != nil {
			log.Printf("[ERROR] loginTemplate.Execute: %v", err)
			http.Error(w, "Internal server error rendering login page", http.StatusInternalServerError)
		}
	case http.MethodPost:
		token := r.FormValue("token")
		claims := &Claims{}

		// Parse and validate the JWT token
		parsedToken, err := ParseJWTToken(token, claims)

		if err != nil || !parsedToken.Valid {
			http.Error(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    token,
			Expires:  time.Now().Add(cookieLastDuration),
			HttpOnly: true,
			Secure:   secureCookie,
			Path:     privateRoutePath,
			SameSite: sameSiteMode,
			MaxAge:   int(cookieLastDuration.Seconds()),
		})

		// Redirect to the home page or protected resource
		http.Redirect(w, r, privateRoutePath, http.StatusFound)
	}
}

// detectMisplacedToken returns a 400 with a clear message when the caller
// accidentally puts "access_token=<jwt>" in the URL path instead of as a
// query parameter (e.g. /app/access_token=eyJ... instead of /app/?access_token=eyJ...).
// Without this the file server either 404s or 500s depending on the token content,
// giving the caller no useful signal about what went wrong.
func detectMisplacedToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "access_token=") {
			http.Error(w,
				"Malformed URL: '"+queryParamKey+"' must be a query parameter, not part of the path.\n"+
					"Use: "+r.URL.Path[:strings.Index(r.URL.Path, queryParamKey)-0]+"?"+queryParamKey+"=<token>",
				http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Middleware to check JWT in cookies
func authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authType == "bypass" {
			log.Printf("[WARN] AUTH_TYPE=bypass: serving %s unauthenticated", r.URL.Path)
			next.ServeHTTP(w, r)
			return
		}

		var token string
		switch authType {
		case "jwt-cookie":
			cookie, err := r.Cookie(cookieName)
			if err != nil {
				log.Printf("[WARN] Auth failed: missing cookie for %s from %s", r.URL.Path, r.RemoteAddr)
				http.Redirect(w, r, loginPath, http.StatusFound)
				return
			}
			token = cookie.Value
		case "jwt-query-param":
			token = r.URL.Query().Get(queryParamKey)
		case "auto":
			cookie, err := r.Cookie(cookieName)
			if err != nil {
				token = r.URL.Query().Get(queryParamKey)
			} else {
				token = cookie.Value
			}
			if token == "" {
				log.Printf("[WARN] Auth failed: no token for %s from %s", r.URL.Path, r.RemoteAddr)
				http.Redirect(w, r, loginPath, http.StatusFound)
				return
			}
		}

		claims := &Claims{}
		parsedToken, err := ParseJWTToken(token, claims)
		if err != nil || !parsedToken.Valid {
			log.Printf("[WARN] Auth failed: invalid token for %s from %s", r.URL.Path, r.RemoteAddr)
			http.Redirect(w, r, loginPath, http.StatusFound)
			return
		}

		// Token is valid...
		next.ServeHTTP(w, r)
	})
}

func init() {
	initSameSite()
}

func main() {
	// Check for the version sub-command before flag.Parse so that unknown flags
	// don't cause a spurious error when the user just wants version info.
	if len(os.Args) > 1 && os.Args[1] == "version" {
		printVersionBuildInfo()
		os.Exit(0)
	}

	jwtParserOptionsLookup = map[string]jwt.ParserOption{
		"HS256": jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Name}),
		"RS256": jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Name}),
	}

	// Command-line arguments
	staticDir := flag.String("web-root", "", "Directory to serve static files from")
	publicDir := flag.String("public-root", "", "Public Directory to serve static files from. Optional")
	port := flag.String("port", "8080", "Port to listen on")
	flag.StringVar(&signingMethod, "jwt-sign", "HS256", "JWT Signing method. Value can be HS256 (HMAC using SHA256) or RS256 (RSA using SHA256)")
	rsaPubKeyPath := flag.String("rsa-public-key", "", "File path - RSA public key used when signing method is RS256")
	tlsCertPath := flag.String("tlscert", "", "File path - TLS certificate (PEM). Together with -tlskey the server listens on HTTPS instead of HTTP")
	tlsKeyPath := flag.String("tlskey", "", "File path - TLS private key (PEM). Together with -tlscert the server listens on HTTPS instead of HTTP")

	flag.Usage = func() {
		flag.PrintDefaults()
		fmt.Println(`
							***** static web server with jwt auth *****
		This web server serves static files and protected with jwt auth. Apart from command flags the env vars below will override it

		- JWT_SECRET - The secret to validate the jwt token
		- JWT_SIGN - override option --jwt-sign with same value.
		- RSA_PUBLIC_KEY - override option --rsa-public-key
		- SESSION_COOKIE_NAME - the session cookie name used to get the jwt token. Default is statis_web_srv_session

		- WEB_ROOT - The protected directory path to serve files from. Can be relative path to the current working dir, or absolute path.
		  Pay attention to extra slashes for WEB_ROOT and PUBLIC_ROOT.
		  The html path will be the same without dot if it is relative. Override cmd flag '-web-root'.

		- PUBLIC_ROOT - The non protected directory path to serve files from. Can be relative path to the current dir, or absolute path.

		  Both WEB_ROOT and PUBLIC_ROOT, If it is absolute path then in the URL you need to supply the full directory path from the current working directory.
		  Remember to include PATH_BASE as well if it is set however there is no need to have a directory with the value of PATH_BASE, it is purely for
		  dealing with dumb LB.

		  Override the option '-public-root'

		- LOGIN_PATH - the url path to show the login page. Default is /login. Set it to empty to take the <PATH_BASE>/login. When authentication failed
		  the app will re-direct to this path and show the simple login page.

		- PATH_BASE - Set all the path above relative to this path base. Useful for running behind a dumb load balancer which does not
		  support path rewrite; for eg. Tanzu AVI LB. If not required, set to empty string.

		  Better not to overlap the above three variables. Easiest way is to use relative to the current working dir for WEB_ROOT and
		  PUBLIC_ROOT (if needed). If the app is behind loadbalancer with extra path eg. '/my-ingress-path' then set PATH_BASE=/my-ingress-path
		  If the current working dir is the webroot itself set WEB_ROOT="" (empty string)

		- PORT - http port to listen. Default 8080.

		- TLS_CERT / option '-tlscert' - PEM TLS certificate file.
		- TLS_KEY  / option '-tlskey'  - PEM TLS private key file.
		  When BOTH are set the server listens on HTTPS (with Go's default tls.Config), otherwise plain HTTP.
		  If only one of them is set the program exits with an error.

		- AUTH_TYPE - default is jwt-cookie. Can be:
		  - 'jwt-cookie' - store and get the jwt token from session cookie
		  - 'jwt-query-param' - Get the jwt from query parameter. In this case need to provide a env var. Also there is no login helper for this case.
		    - QUERY_PARAM_KEY - The parameter key. Default is 'access_token'; that is the url is like https://<domain>/path?access_token=<jwt-token-string>
		  - 'auto' - This will try to get token from session cookie and if not then read from the query param. When it is validated a new session cookie
		    will be set.
		  - 'bypass' - This will disable authentication totally

		- SESSION_LIFE_TIME - the lifetime of the session cookie. Default is 1h (that is 1 hour)
		- SECURE_COOKIE - set the secure property of the session cookie. Default is true. Set to false if you are testing and not using https
		`)
	}
	flag.Parse()

	if method := os.Getenv("JWT_SIGN"); method != "" {
		signingMethod = method
	}
	if rsapubkey := os.Getenv("RSA_PUBLIC_KEY"); rsapubkey != "" {
		*rsaPubKeyPath = rsapubkey
	}
	if tlsCert := os.Getenv("TLS_CERT"); tlsCert != "" {
		*tlsCertPath = tlsCert
	}
	if tlsKey := os.Getenv("TLS_KEY"); tlsKey != "" {
		*tlsKeyPath = tlsKey
	}
	switch signingMethod {
	case "HS256":
		jwtSecretStr := os.Getenv("JWT_SECRET")
		if jwtSecretStr == "" {
			log.Fatal("JWT_SECRET environment variable is required")
		}
		jwtSecret = []byte(jwtSecretStr)
	case "RS256":
		if *rsaPubKeyPath == "" {
			log.Fatal("[ERROR] Option jwt-sign is RS256 but option rsa-public-key is not provided")
		}
		rsaPubKeyBt, err := os.ReadFile(*rsaPubKeyPath)
		if err != nil {
			log.Fatalf("[ERROR] Cannot read RSA public key file %q: %v", *rsaPubKeyPath, err)
		}
		block, _ := pem.Decode(rsaPubKeyBt)
		if block == nil {
			log.Fatal("[ERROR] Failed to decode PEM block from RSA public key file")
		}
		// Support both a bare PKIX public key (BEGIN PUBLIC KEY) and a full
		// X.509 certificate (BEGIN CERTIFICATE).
		switch block.Type {
		case "PUBLIC KEY":
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				log.Fatalf("[ERROR] x509.ParsePKIXPublicKey: %v", err)
			}
			var ok bool
			if rsaPubKey, ok = pub.(*rsa.PublicKey); !ok {
				log.Fatal("[ERROR] RSA public key file does not contain an RSA key")
			}
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				log.Fatalf("[ERROR] x509.ParseCertificate: %v", err)
			}
			var ok bool
			if rsaPubKey, ok = cert.PublicKey.(*rsa.PublicKey); !ok {
				log.Fatal("[ERROR] Certificate does not contain an RSA public key")
			}
		default:
			log.Fatalf("[ERROR] Unsupported PEM block type %q; expected 'PUBLIC KEY' or 'CERTIFICATE'", block.Type)
		}
	}

	loginPath = os.Getenv("LOGIN_PATH")
	if loginPath == "" {
		loginPath = "/login"
	}

	cookieName = os.Getenv("SESSION_COOKIE_NAME")
	if cookieName == "" {
		cookieName = "statis_web_srv_session"
	}

	secureCookieStr := os.Getenv("SECURE_COOKIE")
	var err error
	if secureCookieStr == "" {
		secureCookie = true
	} else {
		if secureCookie, err = strconv.ParseBool(secureCookieStr); err != nil {
			log.Printf("[WARN] SECURE_COOKIE value %q is not a valid bool, defaulting to true", secureCookieStr)
			secureCookie = true
		}
	}

	listenPort := os.Getenv("PORT")
	if listenPort == "" {
		listenPort = *port
	}

	tlsEnabled := *tlsCertPath != "" || *tlsKeyPath != ""
	if tlsEnabled && (*tlsCertPath == "" || *tlsKeyPath == "") {
		log.Fatalf("[ERROR] HTTPS requires both -tlscert and -tlskey (tlscert=%q tlskey=%q)", *tlsCertPath, *tlsKeyPath)
	}

	authType = os.Getenv("AUTH_TYPE")
	if authType == "" {
		authType = "jwt-cookie"
	}

	fmt.Println("[INFO] authType is " + authType)
	if authType == "bypass" {
		fmt.Fprintf(os.Stderr, "\n[WARN] ************************************************************\n")
		fmt.Fprintf(os.Stderr, "[WARN] AUTH_TYPE=bypass — authentication is DISABLED\n")
		fmt.Fprintf(os.Stderr, "[WARN] ************************************************************\n\n")
	}

	queryParamKey = os.Getenv("QUERY_PARAM_KEY")
	if queryParamKey == "" {
		queryParamKey = "access_token"
	}

	// Path Base when dealing with LB without the re-write feature like Tanzu AVI (yuk)
	pathBase = os.Getenv("PATH_BASE")

	blockedPathsEnabled = os.Getenv("BLOCKED_PATHS_ENABLED") != "false"
	webRoot = os.Getenv("WEB_ROOT")
	if webRoot == "" {
		webRoot = *staticDir
	}
	fmt.Fprintf(os.Stderr, "[INFO] Web root: %s\n", webRoot)

	publicRoot = os.Getenv("PUBLIC_ROOT")
	if publicRoot == "" {
		publicRoot = *publicDir
	}

	sessionLifeTimeStr := os.Getenv("SESSION_LIFE_TIME")
	if sessionLifeTimeStr == "" {
		sessionLifeTimeStr = "1h"
	}
	var durationErr error
	cookieLastDuration, durationErr = time.ParseDuration(sessionLifeTimeStr)
	if durationErr != nil {
		log.Printf("[WARN] SESSION_LIFE_TIME value %q is invalid (%v), defaulting to 1h", sessionLifeTimeStr, durationErr)
		cookieLastDuration = time.Hour
	}

	if strings.HasPrefix(webRoot, ".") {
		stripPrefixPrivate = strings.TrimPrefix(webRoot, ".")
		privateRoutePath = stripPrefixPrivate + "/"
	} else {
		privateRoutePath = webRoot + "/"
		stripPrefixPrivate = webRoot
	}

	if strings.HasPrefix(publicRoot, ".") {
		stripPrefixPublic = strings.TrimPrefix(publicRoot, ".")
		publicRoutePath = stripPrefixPublic + "/"
	} else {
		publicRoutePath = publicRoot + "/"
		stripPrefixPublic = publicRoot
	}

	stripPrefixPrivate = pathBase + stripPrefixPrivate
	stripPrefixPublic = pathBase + stripPrefixPublic
	privateRoutePath = pathBase + privateRoutePath
	publicRoutePath = pathBase + publicRoutePath
	loginPath = pathBase + loginPath

	if cwd, err := os.Getwd(); err == nil {
		fmt.Fprintf(os.Stderr, "[INFO] Filesystem - Current working directory: '%s'", cwd)
	}
	fmt.Fprintf(os.Stderr, " PATH_BASE: '%s' WEB_ROOT: '%s' PUBLIC_ROOT: '%s' LOGIN_PATH: '%s'\n", pathBase, webRoot, publicRoot, loginPath)
	fmt.Fprintf(os.Stderr, "[INFO] URL Path - privateRoutePath: '%s' publicRoutePath: '%s' LOGIN_PATH: '%s'\n", privateRoutePath, publicRoutePath, loginPath)

	if blockedPathsEnabled {
		applyBlockedPathPatterns()
		fmt.Fprintf(os.Stderr, "[INFO] Blocked paths filter: ENABLED (%d patterns)\n", len(blockedPaths))
	} else {
		fmt.Fprintln(os.Stderr, "[INFO] Blocked paths filter: DISABLED (BLOCKED_PATHS_ENABLED=false)")
	}
	mux := http.NewServeMux()

	// Routes
	mux.Handle(privateRoutePath, http.StripPrefix(stripPrefixPrivate, authenticate(blockedPathsFilter(blockedPaths, http.FileServer(http.Dir(webRoot))))))

	mux.Handle(loginPath, http.HandlerFunc(loginPageHandler))
	if publicRoot != "" {
		mux.Handle(publicRoutePath, http.StripPrefix(stripPrefixPublic, http.FileServer(http.Dir(publicRoot))))
	}

	// Wrap the entire mux so misplaced token detection runs for all routes.
	handler := detectMisplacedToken(mux)
	handler = securityHeaders(handler)

	srv := &http.Server{
		Addr:    ":" + listenPort,
		Handler: handler,
	}

	if tlsEnabled {
		srv.TLSConfig = &tls.Config{}
		fmt.Printf("Server is running on port %s (HTTPS)\n", listenPort)
		log.Fatal(srv.ListenAndServeTLS(*tlsCertPath, *tlsKeyPath))
	}

	fmt.Printf("Server is running on port %s (HTTP)\n", listenPort)
	log.Fatal(srv.ListenAndServe())
}
