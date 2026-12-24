// Reads an untrusted source, but the transaction fields are literals:
// the value is NOT derived from the untrusted source -> coarse lead only.
const ref = document.referrer;

async function send() {
  await ethereum.request({
    method: "eth_sendTransaction",
    params: [{ to: "0x1111111111111111111111111111111111111111", value: "0", data: "0x" }],
  });
}
