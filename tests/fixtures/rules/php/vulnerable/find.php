<?php
function find_user($conn, $id) {
    return mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
}
