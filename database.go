package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type DB struct {
	path string
	mux  *sync.RWMutex
}

type DBStructure struct {
	Yams           map[int]yam     `json:"yams"`
	Users          map[int]user    `json:"users"`
	Refresh_Tokens []DB_Refr_Token `json:"refresh_tokens"`
}

type DB_Refr_Token struct {
	ID            int       `json:"id"`
	Expiry_Time   time.Time `json:"expiry_time"`
	Refresh_Token string    `json:"refresh_token"`
}

func newDB(path string) (*DB, error) {
	newDB := DB{path, &sync.RWMutex{}}
	err := newDB.ensureDB()
	if err != nil {
		return &DB{}, err
	}
	return &newDB, nil
}

func (db *DB) ensureDB() error {
	_, err := os.Stat(db.path)
	if os.IsNotExist(err) {
		f, err := os.Create(db.path)
		if err != nil {
			return err
		}
		defer f.Close()
	}
	return nil
}

func (db *DB) loadDB() (DBStructure, error) {
	db.mux.RLock()
	defer db.mux.RUnlock()

	data, err := os.ReadFile(db.path)

	if err != nil {
		return DBStructure{}, err
	}

	dbstruct := DBStructure{}

	err = json.Unmarshal(data, &dbstruct)

	//If file empty
	if dbstruct.Yams == nil && dbstruct.Users == nil {
		return DBStructure{Yams: map[int]yam{}, Users: map[int]user{}, Refresh_Tokens: []DB_Refr_Token{}}, nil
	}

	if err != nil {
		return DBStructure{}, err
	}

	return dbstruct, nil
}

func (db *DB) writeDB(dbstruct DBStructure) error {
	db.mux.Lock()
	defer db.mux.Unlock()
	data, err := json.Marshal(dbstruct)
	if err != nil {
		return err
	}
	err = os.WriteFile(db.path, data, os.FileMode(0644))

	if err != nil {
		return err
	}
	return nil
}

func (db *DB) getAllYams() ([]yam, error) {
	yamArr := []yam{}
	dbstruct, err := db.loadDB()
	if err != nil {
		return []yam{}, err
	}
	for _, val := range dbstruct.Yams {
		yamArr = append(yamArr, val)
	}
	return yamArr, nil
}

func (db *DB) getAllRefreshTokens() ([]DB_Refr_Token, error) {
	refrTokenArr := []DB_Refr_Token{}
	dbstruct, err := db.loadDB()
	if err != nil {
		return []DB_Refr_Token{}, err
	}
	return append(refrTokenArr, dbstruct.Refresh_Tokens...), nil
}

func (db *DB) newYamID() (int, error) {
	dbstruct, err := db.loadDB()
	if err != nil {
		return -1, nil
	}
	return len(dbstruct.Yams) + 1, nil
}

func (db *DB) newUserID() (int, error) {
	dbstruct, err := db.loadDB()
	if err != nil {
		return -1, nil
	}
	return len(dbstruct.Users) + 1, nil
}

func (db *DB) createYamStruct(data io.ReadCloser) (yam, error) {
	dec := json.NewDecoder(data)

	id, err := db.newYamID()

	if err != nil {
		return yam{}, err
	}

	newYam := yam{
		ID: id,
	}

	err = dec.Decode(&newYam)

	if err != nil {
		return yam{}, nil
	}

	newYam.filterForProfane()

	return newYam, nil
}

func (db *DB) createYam(data io.ReadCloser, userID   int) (yam, error) {
	newYam, err := db.createYamStruct(data)

	if err != nil {
		return yam{}, err
	}

	newYam.Author_ID = userID
	
	usrname, err := db.getUsernameByID(userID)

	if err != nil {
		return yam{}, err
	}

	newYam.Username = usrname

	err = db.appendDBYam(newYam)

	if err != nil {
		return yam{}, err
	}

	return newYam, nil
}

func (db *DB) validatePotential(body io.ReadCloser) (user, error) {
	newUser := jsonUser{}

	dec := json.NewDecoder(body)

	err := dec.Decode(&newUser)

	if err != nil {
		return user{}, errors.New("error decoding request")
	}

	potUser, exists := db.getByEmail(newUser.Email)

	if !exists || bcrypt.CompareHashAndPassword(potUser.Password, []byte(newUser.Password)) != nil {
		return user{}, errors.New("invalid login details, please try again")
	}

	return potUser, nil
}

func (db *DB) createTempUser(body io.ReadCloser) (user, error) {
	defer body.Close()

	newUser := jsonUser{}

	id, err := db.newUserID()

	if err != nil {
		return user{}, err
	}

	finalUser := user{
		ID: id,
	}

	dec := json.NewDecoder(body)

	err = dec.Decode(&newUser)

	if err != nil {
		return user{}, err
	}

	finalUser.Password, err = bcrypt.GenerateFromPassword([]byte(newUser.Password), bcrypt.DefaultCost)

	finalUser.Email = newUser.Email

	finalUser.Username = newUser.Username

	if err != nil {
		return user{}, errors.New("error creating password")
	}

	return finalUser, nil
}

func (db *DB) createUser(body io.ReadCloser) (user, error) {
	defer body.Close()

	newUser := jsonUser{}

	id, err := db.newUserID()

	if err != nil {
		return user{}, err
	}

	finalUser := user{
		ID:           id,
		Is_Yam_Preem: false,
	}

	dec := json.NewDecoder(body)

	err = dec.Decode(&newUser)

	if err != nil {
		return user{}, err
	}
	if len(newUser.Password) == 0 || len(newUser.Username) == 0 || len(newUser.Email) == 0 {
		return user{}, errors.New("cannot have empty fields")
	}

	finalUser.Password, err = bcrypt.GenerateFromPassword([]byte(newUser.Password), bcrypt.DefaultCost)

	if err != nil {
		return user{}, errors.New("error creating password")
	}

	if _, exists := db.getByEmail(newUser.Email); exists {
		return user{}, errors.New("email already exists")
	}

	if _, exists := db.getByUsername(newUser.Username); exists {
		return user{}, errors.New("username already taken, pick a new one!")
	}

	finalUser.Email = newUser.Email
	finalUser.Username = newUser.Username

	return finalUser, nil
}

func (db *DB) appendDBYam(yam yam) error {
	dbStruct, err := db.loadDB()
	if err != nil {
		return err
	}

	dbStruct.Yams[yam.ID] = yam

	err = db.writeDB(dbStruct)
	if err != nil {
		return err
	}

	return nil
}

func (db *DB) appendDBUser(user user) error {
	dbStruct, err := db.loadDB()
	if err != nil {
		return err
	}

	dbStruct.Users[user.ID] = user

	err = db.writeDB(dbStruct)

	if err != nil {
		return err
	}

	return nil
}

func (db *DB) appendDBRefrToken(refrToken DB_Refr_Token) error {
	dbstruct, err := db.loadDB()

	if err != nil {
		return err
	}

	dbstruct.Refresh_Tokens = append(dbstruct.Refresh_Tokens, refrToken)

	err = db.writeDB(dbstruct)

	if err != nil {
		return err
	}

	return nil
}

func (db *DB) updateUser(updatedUser *user, userID int) (user, error) {
	dbstruct, err := db.loadDB()

	if err != nil {
		return user{}, err
	}

	hashedPass, err := bcrypt.GenerateFromPassword([]byte(updatedUser.Password), bcrypt.DefaultCost)

	if err != nil {
		return user{}, err
	}

	updatedUser.Password = hashedPass

	if _, ok := dbstruct.Users[userID]; !ok {
		return user{}, errors.New("user not found")
	}

	usrNotPtr := user{
		ID:           userID,
		Email:        updatedUser.Email,
		Username:     updatedUser.Username,
		Password:     updatedUser.Password,
		Is_Yam_Preem: updatedUser.Is_Yam_Preem,
	}

	dbstruct.Users[userID] = usrNotPtr

	db.writeDB(dbstruct)

	return usrNotPtr, nil
}

func (db *DB) makeAndStoreRefreshToken(userID int) (DB_Refr_Token, error) {
	newRefrTokenString, err := createRefreshToken(userID)

	if err != nil {
		return DB_Refr_Token{}, err
	}

	newRefrToken := DB_Refr_Token{
		ID:            userID,
		Expiry_Time:   time.Now().Add(1 * time.Hour),
		Refresh_Token: newRefrTokenString.Refresh_Token,
	}

	err = db.appendDBRefrToken(newRefrToken)

	if err != nil {
		return DB_Refr_Token{}, err
	}

	return newRefrToken, nil
}

func (db *DB) removeRefrToken(tokenstr string) error {
	dbstruct, err := db.loadDB()

	if err != nil {
		return err
	}

	token, err := db.getRefrByToken(tokenstr)

	if err != nil {
		return err
	}

	ommitedTokenArr := dbstruct.Refresh_Tokens[:indexOfRefr(token, dbstruct.Refresh_Tokens)]
	ommitedTokenArr = append(ommitedTokenArr, dbstruct.Refresh_Tokens[indexOfRefr(token, dbstruct.Refresh_Tokens)+1:]...)

	dbstruct.Refresh_Tokens = ommitedTokenArr

	db.writeDB(dbstruct)

	return nil
}

func (db *DB) findAndDeleteRefrToken(header string) error {
	if len(header) < 7 {
		return errors.New("no header found")
	}

	refr_token_string := header[7:]

	fmt.Println(refr_token_string)

	Refr_TokenArr, err := db.getAllRefreshTokens()

	if err != nil {
		return err
	}

	for _, val := range Refr_TokenArr {
		if val.Refresh_Token == refr_token_string && time.Now().Before(val.Expiry_Time) {
			fmt.Println("token found")
			db.removeRefrToken(val.Refresh_Token)
			return nil
		} else if time.Now().Before(val.Expiry_Time) {
			db.removeRefrToken(val.Refresh_Token)
		}
	}

	return errors.New("token not found")
}

func (db *DB) validateRefreshToken(refr_token_string_with_bearer string) (int, error) {
	if len(refr_token_string_with_bearer) < 7 {
		return -1, errors.New("no header found")
	}

	refr_token_string := refr_token_string_with_bearer[7:]

	dbstruct, err := db.loadDB()

	if err != nil {
		return -1, err
	}

	for _, val := range dbstruct.Refresh_Tokens {
		if val.Refresh_Token == refr_token_string && time.Now().Before(val.Expiry_Time) {
			return val.ID, nil
		}
	}

	return -1, errors.New("refresh token not found")
}

func (db *DB) getUsrByID(id int) (user, error) {
	dbstruct, err := db.loadDB()
	if err != nil {
		return user{}, err
	}
	usr, ok := dbstruct.Users[id]
	if !ok {
		return user{}, errors.New("user not found")
	}
	return usr, nil
}

func (db *DB) getUsernameByID(id int) (string, error) {
	usr, err := db.getUsrByID(id)
	if err != nil {
		return "", err
	}
	return usr.Username, nil
}

func (db *DB) getRefrByToken(tokenstr string) (DB_Refr_Token, error) {
	dbstruct, err := db.loadDB()
	if err != nil {
		return DB_Refr_Token{}, err
	}

	for _, val := range dbstruct.Refresh_Tokens {
		if tokenstr == val.Refresh_Token {
			return val, nil
		}
	}

	return DB_Refr_Token{}, errors.New("token not found")
}

func indexOfRefr(token DB_Refr_Token, refrArr []DB_Refr_Token) int {
	for i, val := range refrArr {
		if token.Refresh_Token == val.Refresh_Token {
			return i
		}
	}
	return -1
}

func (db *DB) getByEmail(email string) (user, bool) {
	dbstruct, err := db.loadDB()

	if err != nil {
		return user{}, false
	}

	for _, val := range dbstruct.Users {
		if val.Email == email {
			return val, true
		}
	}

	return user{}, false
}

func (db *DB) getByUsername(username string) (user, bool) {
	dbstruct, err := db.loadDB()

	if err != nil {
		return user{}, false
	}

	for _, val := range dbstruct.Users {
		if val.Username == username {
			return val, true
		}
	}

	return user{}, false
}

func (db *DB) upgradeUser(id int) error {
	dbstruct, err := db.loadDB()

	if err != nil {
		return err
	}

	if dbUser, ok := dbstruct.Users[id]; ok {
		dbUser.Is_Yam_Preem = true

		dbstruct.Users[id] = dbUser

		db.writeDB(dbstruct)
		return nil
	}

	return errors.New("user does not exist")
}

func (db *DB) decodeWebhook(data io.ReadCloser) error {
	webhook := webhookBody{}

	var err error

	json.NewDecoder(data).Decode(&webhook)

	fmt.Println(webhook)

	defer data.Close()

	if webhook.Event == "user.upgraded" {
		err = db.upgradeUser(webhook.Data.ID)
	}

	return err
}
