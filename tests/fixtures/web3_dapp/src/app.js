// A dApp frontend beside the contracts -- the auto-discovery target.
const params = new URLSearchParams(location.search);

async function send() {
  const target = params.get("to");
  await ethereum.request({
    method: "eth_sendTransaction",
    params: [{ to: target, value: "0", data: "0x" }],
  });
}

async function sign(order) {
  await ethereum.request({ method: "eth_sign", params: [order.from, order.hash] });
}
