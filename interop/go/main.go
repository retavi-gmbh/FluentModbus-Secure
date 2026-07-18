// Interop peer built on the simonvetter/modbus Go stack (a reference Modbus/TCP Security
// implementation). Runs either as a TLS server or a TLS client depending on $MODE.
package main

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/simonvetter/modbus"
)

// in-memory holding-register store with role-based write authorization.
type handler struct {
	mu   sync.Mutex
	regs [65536]uint16
}

func (h *handler) HandleHoldingRegisters(req *modbus.HoldingRegistersRequest) ([]uint16, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if req.IsWrite {
		// roles-to-rights: only "operator" may write.
		if req.ClientRole != "operator" {
			fmt.Printf("[go-server] DENY write fc for role %q from %s\n", req.ClientRole, req.ClientAddr)
			return nil, modbus.ErrIllegalFunction
		}
		for i, v := range req.Args {
			h.regs[int(req.Addr)+i] = v
		}
		return nil, nil
	}

	res := make([]uint16, req.Quantity)
	for i := 0; i < int(req.Quantity); i++ {
		res[i] = h.regs[int(req.Addr)+i]
	}
	return res, nil
}

func (h *handler) HandleInputRegisters(req *modbus.InputRegistersRequest) ([]uint16, error) {
	return make([]uint16, req.Quantity), nil
}
func (h *handler) HandleCoils(req *modbus.CoilsRequest) ([]bool, error) {
	return make([]bool, req.Quantity), nil
}
func (h *handler) HandleDiscreteInputs(req *modbus.DiscreteInputsRequest) ([]bool, error) {
	return make([]bool, req.Quantity), nil
}

func main() {
	switch os.Getenv("MODE") {
	case "server":
		runServer(os.Getenv("URL"))
	case "client":
		runClient(os.Getenv("URL"))
	default:
		fmt.Println("MODE must be 'server' or 'client'")
		os.Exit(2)
	}
}

func runServer(url string) {
	serverKeyPair, err := tls.LoadX509KeyPair("/certs/server.cert.pem", "/certs/server.key.pem")
	must(err)
	clientCAs, err := modbus.LoadCertPool("/certs/ca.cert.pem")
	must(err)

	h := &handler{}
	h.regs[10] = 4711 // known value the C# client reads back

	srv, err := modbus.NewServer(&modbus.ServerConfiguration{
		URL:           url,
		MaxClients:    10,
		Timeout:       30 * time.Second,
		TLSServerCert: &serverKeyPair,
		TLSClientCAs:  clientCAs,
	}, h)
	must(err)
	must(srv.Start())
	fmt.Printf("[go-server] listening on %s\n", url)
	select {} // block forever
}

func runClient(url string) {
	clientKeyPair, err := tls.LoadX509KeyPair(os.Getenv("CLIENT_CERT"), os.Getenv("CLIENT_KEY"))
	must(err)
	rootCAs, err := modbus.LoadCertPool("/certs/ca.cert.pem")
	must(err)

	client, err := modbus.NewClient(&modbus.ClientConfiguration{
		URL:           url,
		Timeout:       10 * time.Second,
		TLSClientCert: &clientKeyPair,
		TLSRootCAs:    rootCAs,
	})
	must(err)

	// retry the initial connection while the peer server is still coming up.
	for attempt := 1; ; attempt++ {
		if err = client.Open(); err == nil {
			break
		}
		if attempt >= 10 {
			fail("could not connect: %v", err)
		}
		time.Sleep(time.Second)
	}
	defer client.Close()

	// target unit id 0 (the C# server runs in single-zero-unit mode).
	must(client.SetUnitId(0))

	fmt.Printf("[go-client] connected to %s\n", url)

	// read the value the C# server preset at holding register 10.
	regs, err := client.ReadRegisters(10, 1, modbus.HOLDING_REGISTER)
	must(err)
	fmt.Printf("[go-client] read holding[10] = %d\n", regs[0])
	if regs[0] != 4711 {
		fail("expected holding[10]=4711, got %d", regs[0])
	}

	// write and read back.
	must(client.WriteRegister(20, 1234))
	back, err := client.ReadRegisters(20, 1, modbus.HOLDING_REGISTER)
	must(err)
	fmt.Printf("[go-client] wrote holding[20]=1234, read back %d\n", back[0])
	if back[0] != 1234 {
		fail("round-trip mismatch: got %d", back[0])
	}

	fmt.Println("[go-client] PASS")
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Printf("[go] FAIL: "+format+"\n", args...)
	os.Exit(1)
}
