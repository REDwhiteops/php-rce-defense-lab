<?php
// INERT FIXTURE FOR DETECTOR TESTING ONLY (non-operational).
// This simulates patterns defenders look for: user input + decode + eval.
$payload = $_POST['payload'];
$code = base64_decode($payload);
// eval($code); // intentionally disabled
