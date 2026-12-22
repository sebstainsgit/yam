package main

type user struct {
	ID            int    `json:"id"`
	Email         string `json:"email"`
	Password      []byte `json:"password"`
	Is_Yam_Preem bool   `json:"is_yam_preem"`
}

type jsonUser struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	//difference is password (string)
	Password      string `json:"password"`
	Is_Yam_Preem bool   `json:"is_yam_preem"`
}

type displayUser struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Is_Yam_Preem bool `json:"is_yam_preem"`
}

func (usr *user) omitPassword() displayUser {
	return displayUser{
		usr.ID,
		usr.Email,
		usr.Is_Yam_Preem,
	}
}
