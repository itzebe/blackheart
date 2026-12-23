<?php
class Wallet {
    private array $balances;
    private $total;
    public function mint($to, $amount, $isOwner) {
        if (!isOwner) throw new RuntimeException();
        $this->balances[$to] = $this->balances[$to] + $amount;
        $this->total = $this->total + $amount;
    }
}
