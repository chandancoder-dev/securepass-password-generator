/**
 * SecurePass – script.js
 * Modern Password Generator
 * Uses crypto.getRandomValues() for cryptographically secure randomness.
 * Author: Chandan K R | chandankrc498@gmail.com
 */

'use strict';

// ── Character Sets ────────────────────────────────────────────────────────────
const CHAR_SETS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers:   '0123456789',
  symbols:   '!@#$%^&*()_+-=[]{}|;:,.<>?',
};

// ── DOM References ────────────────────────────────────────────────────────────
const lengthSlider    = document.getElementById('length-slider');
const lengthValue     = document.getElementById('length-value');
const passwordText    = document.getElementById('password-text');
const copyBtn         = document.getElementById('copy-btn');
const copyIcon        = document.getElementById('copy-icon');
const copyLabel       = document.getElementById('copy-label');
const generateBtn     = document.getElementById('generate-btn');
const generateIcon    = document.getElementById('generate-icon');
const strengthBar     = document.getElementById('strength-bar');
const strengthText    = document.getElementById('strength-text');
const strengthBarTrack = document.querySelector('.strength-bar-track');

const cbUppercase = document.getElementById('cb-uppercase');
const cbLowercase = document.getElementById('cb-lowercase');
const cbNumbers   = document.getElementById('cb-numbers');
const cbSymbols   = document.getElementById('cb-symbols');

// ── State ─────────────────────────────────────────────────────────────────────
let currentPassword = '';
let copyTimeout     = null;

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Returns a cryptographically secure random integer in [0, max).
 * @param {number} max
 * @returns {number}
 */
function secureRandom(max) {
  const array = new Uint32Array(1);
  crypto.getRandomValues(array);
  // Reduce modulo bias by rejection sampling is overkill here for UX,
  // but we use a large Uint32 range to minimise bias significantly.
  return array[0] % max;
}

/**
 * Shuffles an array in-place using the Fisher-Yates algorithm with
 * cryptographically secure randomness.
 * @param {Array} array
 * @returns {Array}
 */
function secureShuffle(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = secureRandom(i + 1);
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
}

/**
 * Returns the currently selected character set string.
 * @returns {string}
 */
function buildCharPool() {
  let pool = '';
  if (cbUppercase.checked) pool += CHAR_SETS.uppercase;
  if (cbLowercase.checked) pool += CHAR_SETS.lowercase;
  if (cbNumbers.checked)   pool += CHAR_SETS.numbers;
  if (cbSymbols.checked)   pool += CHAR_SETS.symbols;
  return pool;
}

// ── Password Generation ───────────────────────────────────────────────────────

/**
 * Generates a password of the given length from the given character pool.
 * Guarantees at least one character from each selected set.
 * @param {number} length
 * @param {string} pool
 * @returns {string}
 */
function generatePassword(length, pool) {
  if (!pool) return '';

  // Collect mandatory characters (one from each active set)
  const mandatory = [];
  if (cbUppercase.checked) mandatory.push(CHAR_SETS.uppercase[secureRandom(CHAR_SETS.uppercase.length)]);
  if (cbLowercase.checked) mandatory.push(CHAR_SETS.lowercase[secureRandom(CHAR_SETS.lowercase.length)]);
  if (cbNumbers.checked)   mandatory.push(CHAR_SETS.numbers[secureRandom(CHAR_SETS.numbers.length)]);
  if (cbSymbols.checked)   mandatory.push(CHAR_SETS.symbols[secureRandom(CHAR_SETS.symbols.length)]);

  // Fill the rest with random chars from the full pool
  const rest = [];
  const remaining = Math.max(0, length - mandatory.length);
  for (let i = 0; i < remaining; i++) {
    rest.push(pool[secureRandom(pool.length)]);
  }

  // Combine mandatory + rest, then shuffle to avoid predictable positions
  const combined = secureShuffle([...mandatory, ...rest]);
  return combined.join('');
}

// ── Strength Evaluation ───────────────────────────────────────────────────────

/**
 * Strength levels definition.
 * Uses Shannon entropy (bits) = log2(poolSize) * length.
 */
const STRENGTH_LEVELS = [
  { min: 0,   label: 'Weak',        cls: 'weak' },
  { min: 28,  label: 'Fair',        cls: 'fair' },
  { min: 45,  label: 'Good',        cls: 'good' },
  { min: 60,  label: 'Strong',      cls: 'strong' },
  { min: 80,  label: 'Very Strong', cls: 'very-strong' },
];

/**
 * Calculates password entropy in bits.
 * @param {number} poolSize
 * @param {number} length
 * @returns {number}
 */
function calcEntropy(poolSize, length) {
  if (poolSize === 0 || length === 0) return 0;
  return Math.log2(poolSize) * length;
}

/**
 * Updates the strength bar and label based on entropy.
 * @param {number} entropy
 */
function updateStrengthUI(entropy) {
  let level = STRENGTH_LEVELS[0];
  for (const lvl of STRENGTH_LEVELS) {
    if (entropy >= lvl.min) level = lvl;
  }

  // Remove all level classes, then add current
  const allClasses = STRENGTH_LEVELS.map(l => l.cls);
  strengthBar.classList.remove(...allClasses);
  strengthText.classList.remove(...allClasses);

  strengthBar.classList.add(level.cls);
  strengthText.classList.add(level.cls);
  strengthText.textContent = level.label;

  // Update ARIA
  const pct = Math.min(100, Math.round((entropy / 100) * 100));
  strengthBarTrack.setAttribute('aria-valuenow', pct);
}

// ── Slider Gradient Fill ───────────────────────────────────────────────────────

/**
 * Updates the slider track to visually fill based on current value.
 */
function updateSliderFill() {
  const min = +lengthSlider.min;
  const max = +lengthSlider.max;
  const val = +lengthSlider.value;
  const pct = ((val - min) / (max - min)) * 100;

  lengthSlider.style.background = `linear-gradient(
    to right,
    #8b5cf6 0%,
    #06b6d4 ${pct}%,
    rgba(255,255,255,0.08) ${pct}%,
    rgba(255,255,255,0.08) 100%
  )`;
}

// ── Main Generate Handler ─────────────────────────────────────────────────────

/**
 * Generates a new password and updates the UI.
 * Shows an error state if no character type is selected.
 */
function handleGenerate() {
  const length = +lengthSlider.value;
  const pool   = buildCharPool();

  if (!pool) {
    // No character set selected – shake the checkboxes
    const optionsGroup = document.querySelector('.options-group');
    optionsGroup.classList.remove('shake');
    // Force reflow to restart animation
    void optionsGroup.offsetWidth;
    optionsGroup.classList.add('shake');
    passwordText.textContent = 'Select at least one type!';
    passwordText.classList.add('placeholder');
    currentPassword = '';
    updateStrengthUI(0);
    strengthBar.className = 'strength-bar';
    strengthText.textContent = '—';
    strengthText.className = 'strength-text';
    return;
  }

  // Spin animation on generate button icon
  generateBtn.classList.remove('spin');
  void generateBtn.offsetWidth;
  generateBtn.classList.add('spin');

  const password = generatePassword(length, pool);
  currentPassword = password;

  // Update display
  passwordText.textContent = password;
  passwordText.classList.remove('placeholder');

  // Update strength
  const entropy = calcEntropy(pool.length, length);
  updateStrengthUI(entropy);
}

// ── Copy Handler ──────────────────────────────────────────────────────────────

/**
 * Copies the current password to clipboard and shows visual feedback.
 */
async function handleCopy() {
  if (!currentPassword) return;

  try {
    await navigator.clipboard.writeText(currentPassword);
    showCopiedState();
  } catch (err) {
    // Fallback for older browsers / non-secure contexts
    const textarea = document.createElement('textarea');
    textarea.value = currentPassword;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    try {
      document.execCommand('copy');
      showCopiedState();
    } catch (fallbackErr) {
      console.error('Copy failed:', fallbackErr);
    }
    document.body.removeChild(textarea);
  }
}

/**
 * Temporarily switches copy button to "Copied!" state.
 */
function showCopiedState() {
  if (copyTimeout) clearTimeout(copyTimeout);

  copyBtn.classList.add('copied');
  copyLabel.textContent = 'Copied!';

  // Swap icon to check-circle via lucide
  copyIcon.setAttribute('data-lucide', 'check-circle');
  lucide.createIcons();

  copyTimeout = setTimeout(() => {
    copyBtn.classList.remove('copied');
    copyLabel.textContent = 'Copy';
    copyIcon.setAttribute('data-lucide', 'copy');
    lucide.createIcons();
    copyTimeout = null;
  }, 2000);
}

// ── Event Listeners ───────────────────────────────────────────────────────────

// Slider interaction
lengthSlider.addEventListener('input', () => {
  lengthValue.textContent = lengthSlider.value;
  updateSliderFill();
  // Auto-regenerate on slider change
  if (currentPassword) handleGenerate();
});

// Generate button
generateBtn.addEventListener('click', handleGenerate);

// Copy button
copyBtn.addEventListener('click', handleCopy);

// Auto-regenerate when any checkbox changes (if a password already exists)
[cbUppercase, cbLowercase, cbNumbers, cbSymbols].forEach(cb => {
  cb.addEventListener('change', () => {
    if (currentPassword || true) handleGenerate(); // always regenerate on option change
  });
});

// Keyboard shortcut: Ctrl+G to generate, Ctrl+C when focused on password display
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'g') {
    e.preventDefault();
    handleGenerate();
  }
});

// ── Initialisation ────────────────────────────────────────────────────────────

function init() {
  // Set initial slider fill and length display
  lengthValue.textContent = lengthSlider.value;
  updateSliderFill();

  // Generate a password immediately on page load
  handleGenerate();
}

// Wait for lucide icons to be ready, then init
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  // DOMContentLoaded already fired – small delay so lucide can render
  setTimeout(init, 50);
}
