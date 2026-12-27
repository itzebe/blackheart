// The vulnerable twin: a dApp that builds a transaction and a signature from
// URL state, approves an unbounded amount to a caller-chosen spender, and signs
// with eth_sign and a domain that has no chainId / verifyingContract.

const params = new URLSearchParams(location.search);

async function send() {
  const target = params.get("to");
  const amount = params.get("amount");
  await ethereum.request({
    method: "eth_sendTransaction",
    params: [{ to: target, value: amount, data: "0x" }],
  });
}

async function approveSpender(token) {
  const spender = params.get("spender");
  await token.approve(spender, ethers.constants.MaxUint256);
}

async function sign(order) {
  await ethereum.request({ method: "eth_sign", params: [order.from, order.hash] });
  await ethereum.request({
    method: "eth_signTypedData_v4",
    params: [order.from, { domain: { name: "Order" }, types: {}, message: order }],
  });
}
