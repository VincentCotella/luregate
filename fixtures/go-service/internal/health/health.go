package health

type Status struct {
	Service string `json:"service"`
	Status  string `json:"status"`
}

func Check() Status {
	return Status{
		Service: "fixture-go-service",
		Status:  "ok",
	}
}
