// A1-36 ambient background: faithful port of the reference dashboard's
// animated manifold wave on <canvas id="three-background">, using the local
// three.min.js global (no CDN import). Paused via setAnimationLoop; falls
// back to a plain dark gradient if WebGL is unavailable. Runs on every page.
(function () {
  var canvas = document.getElementById('three-background');
  if (!canvas) return;
  if (!window.THREE) { canvas.classList.add('background-fallback'); return; }

  var renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: canvas, antialias: true, alpha: true });
  } catch (e) {
    canvas.classList.add('background-fallback'); return;
  }

  var clock = document.getElementById('clock');
  if (clock) {
    function tick() {
      var d = new Date();
      clock.textContent = [d.getHours(), d.getMinutes(), d.getSeconds()]
        .map(function (n) { return ('0' + n).slice(-2); }).join(':');
    }
    tick();
    setInterval(tick, 1000);
  }

  renderer.setClearColor(0x000000, 0);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.7));

  var scene = new THREE.Scene();
  var camera = new THREE.PerspectiveCamera(42, 1, 0.1, 90);
  camera.position.set(0, 3.4, 11);
  camera.lookAt(0, 0, 0);

  var cols = 118;
  var rows = 54;
  var pointCount = cols * rows;
  var positions = new Float32Array(pointCount * 3);
  var base = new Float32Array(pointCount * 2);
  var colors = new Float32Array(pointCount * 3);
  var color = new THREE.Color();

  for (var row = 0; row < rows; row += 1) {
    for (var col = 0; col < cols; col += 1) {
      var index = row * cols + col;
      var x = (col / (cols - 1) - 0.5) * 18;
      var z = (row / (rows - 1) - 0.5) * 8.2;
      base[index * 2] = x;
      base[index * 2 + 1] = z;

      var fade = 0.34 + 0.48 * (row / rows);
      color.setRGB(fade, fade, fade);
      colors[index * 3] = color.r;
      colors[index * 3 + 1] = color.g;
      colors[index * 3 + 2] = color.b;
    }
  }

  var pointGeometry = new THREE.BufferGeometry();
  var positionAttribute = new THREE.BufferAttribute(positions, 3);
  positionAttribute.setUsage(THREE.DynamicDrawUsage);
  pointGeometry.setAttribute('position', positionAttribute);
  pointGeometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));

  var pointMaterial = new THREE.PointsMaterial({
    size: 0.035,
    vertexColors: true,
    transparent: true,
    opacity: 0.62,
    depthWrite: false,
    blending: THREE.AdditiveBlending
  });
  var surface = new THREE.Points(pointGeometry, pointMaterial);
  surface.rotation.x = -0.72;
  surface.position.set(1.4, -1.1, -0.3);
  scene.add(surface);

  var lineGroup = new THREE.Group();
  lineGroup.position.copy(surface.position);
  lineGroup.rotation.copy(surface.rotation);
  scene.add(lineGroup);

  var streamLines = Array.from({ length: 9 }, function (_, index) {
    var geometry = new THREE.BufferGeometry();
    var linePositions = new Float32Array(cols * 3);
    var attr = new THREE.BufferAttribute(linePositions, 3);
    attr.setUsage(THREE.DynamicDrawUsage);
    geometry.setAttribute('position', attr);
    var material = new THREE.LineBasicMaterial({
      color: index % 3 === 0 ? 0xffffff : 0xb8c7d6,
      transparent: true,
      opacity: index % 3 === 0 ? 0.22 : 0.13,
      blending: THREE.AdditiveBlending
    });
    var line = new THREE.Line(geometry, material);
    line.userData = { row: 5 + index * 5, phase: index * 0.61 };
    lineGroup.add(line);
    return line;
  });

  var pointer = new THREE.Vector2(0, 0);
  window.addEventListener('pointermove', function (event) {
    pointer.x = event.clientX / window.innerWidth - 0.5;
    pointer.y = event.clientY / window.innerHeight - 0.5;
  });

  function wave(x, z, time) {
    return (
      Math.sin(x * 0.72 + time * 0.78) * 0.44 +
      Math.sin((x + z) * 1.02 - time * 0.52) * 0.24 +
      Math.cos(z * 1.54 + time * 0.36) * 0.18
    );
  }

  function updateGeometry(time) {
    var array = positionAttribute.array;
    for (var i = 0; i < pointCount; i += 1) {
      var bx = base[i * 2];
      var bz = base[i * 2 + 1];
      var rowRatio = (bz / 8.2) + 0.5;
      var drift = Math.sin(time * 0.18 + rowRatio * Math.PI) * 0.55;
      var y = wave(bx + drift, bz, time);
      var offset = i * 3;
      array[offset] = bx + drift;
      array[offset + 1] = y;
      array[offset + 2] = bz;
    }
    positionAttribute.needsUpdate = true;

    streamLines.forEach(function (line) {
      var linePositions = line.geometry.getAttribute('position');
      var lz = ((line.userData.row / (rows - 1)) - 0.5) * 8.2;
      for (var c = 0; c < cols; c += 1) {
        var lx = (c / (cols - 1) - 0.5) * 18;
        var shimmer = Math.sin(c * 0.19 + time * 1.15 + line.userData.phase) * 0.15;
        linePositions.setXYZ(c, lx + shimmer, wave(lx, lz, time) + 0.035, lz);
      }
      linePositions.needsUpdate = true;
    });
  }

  function resize() {
    var width = canvas.clientWidth || window.innerWidth;
    var height = canvas.clientHeight || window.innerHeight;
    renderer.setSize(width, height, false);
    camera.aspect = width / Math.max(height, 1);
    camera.updateProjectionMatrix();
  }

  function animate(timeMs) {
    var time = timeMs * 0.001;
    updateGeometry(time);
    surface.rotation.z = pointer.x * 0.035;
    lineGroup.rotation.z = surface.rotation.z;
    surface.position.y = -1.12 + pointer.y * 0.18;
    lineGroup.position.y = surface.position.y;
    renderer.render(scene, camera);
  }

  resize();
  updateGeometry(0);
  window.addEventListener('resize', resize);
  renderer.setAnimationLoop(animate);
})();