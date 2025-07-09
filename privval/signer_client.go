package privval

import (
	"sync"
	"time"

	"github.com/pkg/errors"

	"github.com/tendermint/tendermint/crypto"
	"github.com/tendermint/tendermint/types"
)

// SignerClient implements PrivValidator.
// Handles remote validator connections that provide signing services
type SignerClient struct {
	// This version of tendermint doesn't return errors from `getPublicKey()`, but also doesn't check for nil
	// values.
	// We could fix this interface by returning an error, but that requires extensive codebase changes.
	// Instead, we know that we get a pubkey at startup to check if we're a validator, so we can just cache this pubkey and
	// reuse it over time.
	cachedPublicKey crypto.PubKey
	pubkeyLock      *sync.Mutex

	endpoint *SignerListenerEndpoint
}

var _ types.PrivValidator = (*SignerClient)(nil)

// NewSignerClient returns an instance of SignerClient.
// it will start the endpoint (if not already started)
func NewSignerClient(endpoint *SignerListenerEndpoint) (*SignerClient, error) {
	if !endpoint.IsRunning() {
		if err := endpoint.Start(); err != nil {
			return nil, errors.Wrap(err, "failed to start listener endpoint")
		}
	}

	return &SignerClient{
		endpoint:        endpoint,
		cachedPublicKey: nil,
		pubkeyLock:      &sync.Mutex{},
	}, nil
}

// Close closes the underlying connection
func (sc *SignerClient) Close() error {
	return sc.endpoint.Close()
}

// IsConnected indicates with the signer is connected to a remote signing service
func (sc *SignerClient) IsConnected() bool {
	return sc.endpoint.IsConnected()
}

// WaitForConnection waits maxWait for a connection or returns a timeout error
func (sc *SignerClient) WaitForConnection(maxWait time.Duration) error {
	return sc.endpoint.WaitForConnection(maxWait)
}

//--------------------------------------------------------
// Implement PrivValidator

// Ping sends a ping request to the remote signer
func (sc *SignerClient) Ping() error {
	response, err := sc.endpoint.SendRequest(&PingRequest{})

	if err != nil {
		sc.endpoint.Logger.Error("SignerClient::Ping", "err", err)
		return nil
	}

	_, ok := response.(*PingResponse)
	if !ok {
		sc.endpoint.Logger.Error("SignerClient::Ping", "err", "response != PingResponse")
		return err
	}

	return nil
}

// GetPubKey retrieves a public key from a remote signer
func (sc *SignerClient) GetPubKey() crypto.PubKey {
	sc.pubkeyLock.Lock()
	defer sc.pubkeyLock.Unlock()

	// Return a cached version if we have it.
	// This avoids needless requests to a remote signer, and avoids the case where if a future pubkey
	// request fails, a nil value is returned (which will eventually cause the consensus module to NPE or panic)
	if sc.cachedPublicKey != nil {
		return sc.cachedPublicKey
	}

	// Request a pubkey from remote
	response, err := sc.endpoint.SendRequest(&PubKeyRequest{})
	if err != nil {
		return nil
	}

	pubKeyResp, ok := response.(*PubKeyResponse)
	if !ok {
		sc.endpoint.Logger.Error("unable to get public key from remote", "err", "bad resonse type")
		return nil
	}

	if pubKeyResp.Error != nil {
		sc.endpoint.Logger.Error("failed to get public key from remote", "err", pubKeyResp.Error)
		return nil
	}
	sc.endpoint.Logger.Error("got public key from remote", "address", pubKeyResp.PubKey.Address())

	// Cache public key to avoid future fetches.
	sc.cachedPublicKey = pubKeyResp.PubKey

	return pubKeyResp.PubKey
}

// SignVote requests a remote signer to sign a vote
func (sc *SignerClient) SignVote(chainID string, vote *types.Vote) error {
	response, err := sc.endpoint.SendRequest(&SignVoteRequest{Vote: vote})
	if err != nil {
		return err
	}

	resp, ok := response.(*SignedVoteResponse)
	if !ok {
		return ErrUnexpectedResponse
	}

	if resp.Error != nil {
		return resp.Error
	}
	*vote = *resp.Vote

	return nil
}

// SignProposal requests a remote signer to sign a proposal
func (sc *SignerClient) SignProposal(chainID string, proposal *types.Proposal) error {
	response, err := sc.endpoint.SendRequest(&SignProposalRequest{Proposal: proposal})
	if err != nil {
		return err
	}

	resp, ok := response.(*SignedProposalResponse)
	if !ok {
		return ErrUnexpectedResponse
	}
	if resp.Error != nil {
		return resp.Error
	}
	*proposal = *resp.Proposal

	return nil
}

// SignSideTxResult set sign bytes
func (sc *SignerClient) SignSideTxResult(data *types.SideTxResultWithData) error {
	response, err := sc.endpoint.SendRequest(&SignSideTxRequest{SideTx: data})
	if err != nil {
		return err
	}

	resp, ok := response.(*SignedSideTxResponse)
	if !ok {
		return ErrUnexpectedResponse
	}
	if resp.Error != nil {
		return resp.Error
	}
	*data = *resp.SideTx

	return nil
}
