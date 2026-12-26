package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"text/template"

	"github.com/joho/godotenv"
)

const metricsTemplate = `
<html>
	<body>
    	<h1 style="color:red">Welcome, Yam Admin</h1>
    	<p>Yam has been visited {{.}} times!</p>
	</body>
</html>`

const pathToDB = "./database.json"

func cors(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		h(w, r)
	}
}

func (apicfg *apiConfig) handleUpgradeWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	hdr := r.Header.Get("Authorization")

	if hdr == "" {
		respondWithError(w, http.StatusUnauthorized, "header(s) not present")
		return
	}

	if hdr[7:] != apicfg.polkaApiKey {
		respondWithError(w, http.StatusUnauthorized, "invalid header")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusMethodNotAllowed, "error connecting to database")
		return
	}

	err = DB.decodeWebhook(r.Body)

	if err != nil {
		respondWithError(w, http.StatusNotFound, err.Error())
		return
	}

	respondWithJSON(w, http.StatusNoContent, "")
}

func (apicfg *apiConfig) handleDeleteYam(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	hdr := r.Header.Get("Authorization")

	if hdr == "" {
		respondWithError(w, http.StatusUnauthorized, "header(s) not present")
		return
	}

	strUserID, err := apicfg.validateJWT(hdr)

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "error validating token")
		return
	}

	userID, err := strconv.Atoi(strUserID)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error parsing id to string")
		return
	}

	strID := r.PathValue("yamID")

	yamID, err := strconv.Atoi(strID)

	if err != nil {
		log.Fatal(err)
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	dbstruct, err := DB.loadDB()

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error loading database")
		return
	}

	yam, ok := dbstruct.Yams[yamID]

	if !ok {
		respondWithError(w, http.StatusBadRequest, "yam not found")
		return
	}

	if yam.Author_ID != userID {
		respondWithError(w, http.StatusForbidden, "authorised user not author of yam")
		return
	}

	delete(dbstruct.Yams, yamID)

	respondWithJSON(w, http.StatusNoContent, "")
}

func handleRevokeAccessToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	hdr := r.Header.Get("Authorization")

	if hdr == "" {
		respondWithError(w, http.StatusUnauthorized, "header(s) not present")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	err = DB.findAndDeleteRefrToken(hdr)

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, err.Error())
		return
	}

	respondWithJSON(w, http.StatusNoContent, nil)
}

// Handles refresh endpoint
func (apicfg *apiConfig) handleVerifyAccessToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	hdr := r.Header.Get("Authorization")

	if hdr == "" {
		respondWithError(w, http.StatusUnauthorized, "header(s) not present")
		return
	}

	userID, err := DB.validateRefreshToken(hdr)

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "error validating refresh token")
		return
	}

	user, err := DB.getUsrByID(userID)

	if err != nil {
		respondWithError(w, http.StatusBadRequest, "error finding user")
		return
	}

	newJWT, err := apicfg.createJWT(user)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating a new refresh token")
		return
	}

	respondWithJSON(w, http.StatusOK, newJWT)
}

// Handles updating user info with a jwt, nothing else
func (apicfg *apiConfig) handleVerifyJWT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	hdr := r.Header.Get("Authorization")

	if hdr == "" {
		respondWithError(w, http.StatusUnauthorized, "header(s) not present")
		return
	}

	strID, err := apicfg.validateJWT(r.Header.Get("Authorization"))

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "error validating token")
		return
	}

	userID, err := strconv.Atoi(strID)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error parsing id to int")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	userDetailsInRequest, err := DB.createTempUser(r.Body)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, err.Error())
		return
	}

	userInDB, err := DB.updateUser(&userDetailsInRequest, userID)

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, err.Error())
		return
	}

	respondWithJSON(w, http.StatusOK, userInDB.omitPassword())
}

// Handles creating a JWT and a refresh token to login in future. The refr token is just used to make a new JWT to log in again.
func (apicfg *apiConfig) handleCreateJWT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	createdUser, err := DB.validatePotential(r.Body)

	if err != nil {
		respondWithError(w, http.StatusBadRequest, err.Error())
		return
	}

	jwtResp, err := apicfg.createJWTWithResponse(createdUser)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating JWT")
		return
	}

	respondWithJSON(w, 200, jwtResp)
}

func handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database poop")
		return
	}

	createdUser, err := DB.createUser(r.Body)

	if err != nil {
		respondWithError(w, http.StatusBadRequest, err.Error())
		return
	}

	err = DB.appendDBUser(createdUser)

	if err != nil {
		respondWithError(w, http.StatusBadRequest, err.Error())
		return
	}

	respondWithJSON(w, http.StatusCreated, createdUser.omitPassword())
}

func handleGetSingleYam(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	strId := r.PathValue("id")

	id, err := strconv.Atoi(strId)

	if err != nil {
		log.Fatal(err)
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	yamArr, err := DB.getAllYams()

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error getting yams")
		return
	}

	if id > len(yamArr) || id < 1 {
		respondWithError(w, http.StatusNotFound, "id not found")
	} else {
		respondWithJSON(w, http.StatusOK, yamArr[id-1])
	}

}

func handleGetYams(w http.ResponseWriter, r *http.Request) {
	DB, err := newDB(pathToDB)

	author_id := r.URL.Query().Get("author_id")

	sortType := r.URL.Query().Get("sort")

	if err != nil {
		log.Fatal(err)
		return
	}

	yamArr, err := DB.getAllYams()

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error getting yams from database")
		return
	}

	respondArr := []yam{}

	if author_id != "" {
		authorYamArr := []yam{}

		intAuthorID, err := strconv.Atoi(author_id)

		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "error parsing the query parameter into an integer")
			return
		}

		for _, val := range yamArr {
			if val.Author_ID == intAuthorID {
				authorYamArr = append(authorYamArr, val)
			}
		}
		respondArr = authorYamArr
	} else {
		respondArr = yamArr
	}

	if sortType == "desc" {
		respondArr = reverseOrder(respondArr)
	}
	if len(respondArr) == 0 {
		respondWithJSON(w, http.StatusNoContent, respondArr)
	} else {
		respondWithJSON(w, http.StatusOK, respondArr)
	}
}

// For Posts
func (apicfg *apiConfig) handleCreateYam(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondWithError(w, http.StatusMethodNotAllowed, "invalid request method")
		return
	}

	DB, err := newDB(pathToDB)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating database")
		return
	}

	if r.Header.Get("Authorization") == "" {
		respondWithError(w, http.StatusBadRequest, "header(s) not present")
		return
	}

	strID, err := apicfg.validateJWT(r.Header.Get("Authorization"))

	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "error validating token")
		return
	}

	userID, err := strconv.Atoi(strID)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error parsing id to integer")
		return
	}

	newYam, err := DB.createYam(r.Body, userID)

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "error creating yam")
		return
	}

	if len(newYam.Yam) > 140 || len(newYam.Yam) == 0 {
		respondWithError(w, http.StatusBadRequest, "invalid message length")
		return
	}

	DB.appendDBYam(newYam)

	respondWithJSON(w, 201, newYam)
}

func (cfg *apiConfig) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(fmt.Sprintf("Hits: %d", cfg.stats.fileserverHits)))
}

func (cfg *apiConfig) handleReset(w http.ResponseWriter, r *http.Request) {
	cfg.stats = stats{}
	w.WriteHeader(200)
}

func (cfg *apiConfig) handleAdminMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "invalid request method", http.StatusMethodNotAllowed)
		return
	}

	tmpl, err := template.New("metrics").Parse(metricsTemplate)

	if err != nil {
		http.Error(w, "error creating template", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html")

	if err := tmpl.Execute(w, cfg.stats.fileserverHits); err != nil {
		http.Error(w, "error executing template", http.StatusInternalServerError)
		return
	}
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(200)
	w.Write([]byte("OK"))
}

func main() {
	godotenv.Load()

	jwtSecret := os.Getenv("JWT_SECRET")
	polkaApiKey := os.Getenv("POLKA_API_KEY")

	apiCfg := &apiConfig{jwtSecret: jwtSecret, polkaApiKey: polkaApiKey}

	mux := http.NewServeMux()

	mux.Handle("/", apiCfg.middlewareMetricsInc(http.FileServer(http.Dir("./assets"))))
	mux.Handle("/register", http.FileServer(http.Dir("./assets/register/")))

	mux.HandleFunc("/admin/metrics", cors(apiCfg.handleAdminMetrics))

	mux.HandleFunc("/api/metrics", apiCfg.handleMetrics)

	mux.HandleFunc("/api/reset", apiCfg.handleReset)

	mux.HandleFunc("/api/healthz", handleHealth)

	mux.HandleFunc("/api/login", cors(apiCfg.handleCreateJWT))

	mux.HandleFunc("/api/refresh", apiCfg.handleVerifyAccessToken)

	mux.HandleFunc("/api/users", handleCreateUser)

	mux.HandleFunc("PUT /api/users", apiCfg.handleVerifyJWT)

	mux.HandleFunc("/api/revoke", handleRevokeAccessToken)

	mux.HandleFunc("/api/polka/webhooks", apiCfg.handleUpgradeWebhook)

	mux.HandleFunc("POST /api/yams", cors(apiCfg.handleCreateYam))

	mux.HandleFunc("GET /api/yams", cors(handleGetYams))

	mux.HandleFunc("/api/yams/{id}", handleGetSingleYam)

	mux.HandleFunc("DELETE /api/yams/{yamID}", apiCfg.handleDeleteYam)

	srv := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}

	srv.ListenAndServe()
}
