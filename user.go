package main

type user struct {
	ID           int    `json:"id"`
	Email        string `json:"email"`
	Username     string `json:"username"`
	Password     []byte `json:"password"`
	Is_Yam_Preem bool   `json:"is_yam_preem"`
}

type jsonUser struct {
	ID       int    `json:"id"`
	Email    string `json:"email"`
	Username string `json:"username"`
	//difference is password (string)
	Password     string `json:"password"`
	Is_Yam_Preem bool   `json:"is_yam_preem"`
}

type displayUser struct {
	ID           int    `json:"id"`
	Username     string `json:"username"`
	Email        string `json:"email"`
	Is_Yam_Preem bool   `json:"is_yam_preem"`
}

func (usr *user) omitPassword() displayUser {
	return displayUser{
		usr.ID,
		usr.Username,
		usr.Email,
		usr.Is_Yam_Preem,
	}
}
