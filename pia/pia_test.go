package pia

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestGenerateWireguardServerList(t *testing.T) {
	var input piaServerList
	err := json.Unmarshal([]byte(`{"regions":[
		{"id":"nl_amsterdam","name":"Netherlands","port_forward":true,"servers":{"wg":[
			{"cn":"amsterdam1","ip":"192.0.2.1"},
			{"cn":"amsterdam2","ip":"192.0.2.2"}
		]}},
		{"id":"us_test","name":"US Test","port_forward":false,"servers":{"wg":[
			{"cn":"us1","ip":"192.0.2.3"}
		]}}
	]}`), &input)
	if err != nil {
		t.Fatal(err)
	}

	client := PIAClient{region: "nl_amsterdam", portForwarding: true}
	servers, err := client.generateWireguardServerList(input)
	if err != nil {
		t.Fatal(err)
	}

	want := ServerList{"nl_amsterdam": {
		{Cn: "amsterdam1", IP: "192.0.2.1"},
		{Cn: "amsterdam2", IP: "192.0.2.2"},
	}}
	if !reflect.DeepEqual(servers, want) {
		t.Fatalf("got servers %v, want %v", servers, want)
	}

	client.region = "us_test"
	if _, err := client.generateWireguardServerList(input); err == nil {
		t.Fatal("requested region without port forwarding should return an error")
	}
}
