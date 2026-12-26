package main

import (
	"strings"
)

type yam struct {
	ID        int    `json:"id"`
	Author_ID int    `json:"author_id"`
	Username  string `json:"username"`
	Yam       string `json:"body"`
}

func (yam *yam) filterForProfane() string {
	val := yam.Yam

	splitVal := strings.Split(val, " ")

	returnStr := make([]string, len(splitVal))

	for i, val := range splitVal {
		if strings.ToLower(val) == "parsnip" || strings.ToLower(val) == "swede" || strings.ToLower(val) == "sweet potato" {
			returnStr[i] = "****"
		} else {
			returnStr[i] = val
		}
	}
	strChirp := strings.Join(returnStr, " ")

	yam.Yam = strChirp

	return strChirp
}

func reverseOrder(yamArr []yam) []yam {
	for i, j := 0, len(yamArr)-1; i < j; i, j = i+1, j-1 {
		yamArr[i], yamArr[j] = yamArr[j], yamArr[i]
	}
	return yamArr
}
