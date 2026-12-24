// The guarded twin: the target and calldata are literals, the approval spender
// is a hardcoded allow-listed router with an exact amount, and the EIP-712
// domain pins chainId and verifyingContract. It must produce no lead.

const ROUTER = "0x1111111254EEB25477B68fb85Ed929f73A960582";
const ORDER_TYPES = { Order: [{ name: "amount", type: "uint256" }] };

async function send() {
  await ethereum.request({
    method: "eth_sendTransaction",
    params: [{ to: ROUTER, value: "0", data: "0x1234" }],
  });
}

async function approve(token, amount) {
  await token.approve(ROUTER, amount);
}

async function sign(order) {
  await ethereum.request({
    method: "eth_signTypedData_v4",
    params: [
      order.from,
      {
        domain: { name: "Order", version: "1", chainId: 1, verifyingContract: ROUTER },
        types: ORDER_TYPES,
        message: order,
      },
    ],
  });
}
