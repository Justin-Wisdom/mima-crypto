const assert = require('node:assert/strict');
const THREE = require('./three.min.js');

// Geometric invariants for a model whose front is -Z and right is +X.
for (const yaw of [0, Math.PI / 2, Math.PI, -Math.PI / 2]) {
  for (const [forward, right] of [[2, 0], [-2, 0], [0, 2], [0, -2]]) {
    const roll = right * .06;
    const pitch = -forward * .06;
    const q = new THREE.Quaternion().setFromEuler(new THREE.Euler(pitch, -yaw, -roll, 'YXZ'));
    const front = new THREE.Vector3(0, 0, -1).applyQuaternion(q);
    const side = new THREE.Vector3(1, 0, 0).applyQuaternion(q);
    const up = new THREE.Vector3(0, 1, 0).applyQuaternion(q);
    if (forward) assert(front.y * forward < 0, 'moving front/back must lower/raise the nose');
    if (right) assert(side.y * right < 0, 'moving right/left must lower that side');
    const north = forward * Math.cos(yaw) - right * Math.sin(yaw);
    const east = forward * Math.sin(yaw) + right * Math.cos(yaw);
    assert(up.x * east - up.z * north > 0, 'horizontal thrust tilt must match travel direction');
  }
}
console.log('16 heading/direction geometry cases passed');
