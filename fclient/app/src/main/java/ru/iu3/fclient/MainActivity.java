package ru.iu3.fclient;

import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import androidx.appcompat.app.AppCompatActivity;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;
import android.util.Log;
import android.widget.Toast;
import android.app.Activity;
import android.content.Intent;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;

import ru.iu3.fclient.databinding.ActivityMainBinding;

public class MainActivity extends AppCompatActivity implements TransactionEvents {


    private static final String TAG = "MAIN_ACTIVITY";        // Java логи
    private static final String TAG_NATIVE = "fclient_ndk";   // C++ логи (для поиска)


    static {
        Log.i(TAG, "=== STATIC BLOCK: Loading native libraries ===");
        try {
            System.loadLibrary("fclient");
            Log.i(TAG, "✓ libfclient.so loaded successfully");
        } catch (UnsatisfiedLinkError e) {
            Log.e(TAG, "✗ Failed to load libfclient.so: " + e.getMessage());
        }
        try {
            System.loadLibrary("mbedcrypto");
            Log.i(TAG, "✓ libmbedcrypto.so loaded successfully");
        } catch (UnsatisfiedLinkError e) {
            Log.e(TAG, "✗ Failed to load libmbedcrypto.so: " + e.getMessage());
        }
        Log.i(TAG, "=== STATIC BLOCK: Complete ===");
    }
    private void testCrypto() {

        int rc = initRng();
        Log.i("fclient_java", "initRng rc = " + rc);


        byte[] rnd = randomBytes(16);
        if (rnd != null && rnd.length > 0) {
            Log.i("fclient_java", "rnd[0] = " + (rnd[0] & 0xFF));
        } else {
            Log.i("fclient_java", "rnd is null or empty");
        }


        byte[] key = stringToHex("0123456789ABCDEF0123456789ABCDE0");


        byte[] plain = stringToHex("000000000000000102");


        byte[] enc = encrypt(key, plain);
        Log.i("fclient_java", "ENC length = " + (enc != null ? enc.length : -1));


        byte[] dec = decrypt(key, enc);

        String plainHex = "";
        String decHex = "";
        String encHex = "";
        try {
            plainHex = new String(Hex.encodeHex(plain)).toUpperCase();
            decHex = new String(Hex.encodeHex(dec)).toUpperCase();
            encHex = new String(Hex.encodeHex(enc)).toUpperCase();
        } catch (Exception ex) {
            Log.e("fclient_java", "HEX encode failed", ex);
        }

        Log.i("fclient_java", "PLAIN = " + plainHex);
        Log.i("fclient_java", "ENC = " + encHex);
        Log.i("fclient_java", "DEC   = " + decHex);


        Toast.makeText(this, "DEC = " + decHex, Toast.LENGTH_LONG).show();
    }

    private ActivityMainBinding binding;
    private String pin;
    private ActivityResultLauncher<Intent> activityResultLauncher;


    public native String stringFromJNI();


    public static native int initRng();


    public static native byte[] randomBytes(int no);

    // Шифрование 3DES
    public static native byte[] encrypt(byte[] key, byte[] data);

    // Дешифрование 3DES
    public static native byte[] decrypt(byte[] key, byte[] data);

    // Транзакция: вызов Java из C++ (Часть 3)
    public native boolean transaction(byte[] trd);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "=== onCreate START ===");


        Log.d(TAG, "Inflating layout...");
        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());
        Log.d(TAG, "Layout set successfully");


        Log.i(TAG, "Calling stringFromJNI() to test native library...");
        try {
            String msg = stringFromJNI();
            Log.i(TAG, "✓ stringFromJNI returned: \"" + msg + "\"");
        } catch (UnsatisfiedLinkError e) {
            Log.e(TAG, "✗ stringFromJNI failed: " + e.getMessage());
        } catch (Exception e) {
            Log.e(TAG, "✗ stringFromJNI exception: " + e.getMessage());
        }

        // === ТЕСТЫ ЧАСТИ 1: RNG + 3DES ===
        Log.i(TAG, "=== Starting Part 1 Tests (RNG + 3DES) ===");

        Log.d(TAG, "Initializing RNG...");
        int rng = initRng();
        Log.i(TAG, "initRng() result: " + rng + (rng == 0 ? " [SUCCESS]" : " [FAILED]"));

        if (rng == 0) {
            // Тест случайных чисел
            Log.d(TAG, "Generating 8 random bytes...");
            byte[] rnd = randomBytes(8);
            if (rnd != null) {
                Log.i(TAG, "✓ Random bytes: " + bytesToHex(rnd));
            } else {
                Log.e(TAG, "✗ randomBytes returned null");
            }

            // Тест 3DES
            Log.d(TAG, "Starting 3DES test...");
            byte[] key = "1234567890ABCDEF".getBytes();  // 16 байт = 128 бит
            byte[] plain = "HELLO!!!".getBytes();
            Log.d(TAG, "Key: 16 bytes, Plain: \"" + new String(plain) + "\"");

            byte[] enc = encrypt(key, plain);
            if (enc != null) {
                Log.i(TAG, "✓ Encrypted: " + bytesToHex(enc));
            } else {
                Log.e(TAG, "✗ encrypt returned null");
            }

            byte[] dec = decrypt(key, enc);
            if (dec != null) {
                String result = new String(dec);
                Log.i(TAG, "✓ Decrypted: \"" + result + "\"");
                Log.i(TAG, "3DES test: " + (result.equals("HELLO!!!") ? "PASSED ✓" : "FAILED ✗"));
            } else {
                Log.e(TAG, "✗ decrypt returned null");
            }
        } else {
            Log.e(TAG, "Skipping 3DES test: RNG initialization failed");
        }
        Log.i(TAG, "=== Part 1 Tests Complete ===");

        // === CALLBACK ДЛЯ PINPADACTIVITY ===
        Log.d(TAG, "Registering ActivityResultLauncher...");
        activityResultLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    Log.i(TAG, "=== ActivityResult callback triggered ===");
                    Log.d(TAG, "Result code: " + result.getResultCode());

                    if (result.getResultCode() == Activity.RESULT_OK) {
                        Intent data = result.getData();
                        if (data != null) {
                            pin = data.getStringExtra("pin");
                            Log.i(TAG, "✓ PIN received from PinpadActivity: \"" + pin + "\"");


                            synchronized (MainActivity.this) {
                                Log.d(TAG, "Calling notifyAll() to unblock waiting thread...");
                                MainActivity.this.notifyAll();
                                Log.d(TAG, "notifyAll() called");
                            }
                        } else {
                            Log.e(TAG, "✗ Intent data is null");
                        }
                    } else {
                        Log.w(TAG, "PinpadActivity cancelled or failed");
                    }
                    Log.i(TAG, "=== ActivityResult callback complete ===");
                });
        Log.d(TAG, "ActivityResultLauncher registered");

        Log.i(TAG, "=== onCreate COMPLETE ===");

        testCrypto();
    }


    public static byte[] stringToHex(String s) {
        Log.d(TAG, "stringToHex input: \"" + s + "\"");
        byte[] hex;
        try {
            hex = Hex.decodeHex(s.toCharArray());
            Log.d(TAG, "stringToHex output: " + (hex != null ? hex.length + " bytes" : "null"));
            return hex;
        } catch (DecoderException ex) {
            Log.e(TAG, "Hex decode error: " + ex.getMessage());
            return null;
        }
    }


    private String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }


    @Override
    public String enterPin(int ptc, String amount) {
        Log.i(TAG, "=== enterPin() CALLED from C++ ===");
        Log.i(TAG, "Parameters: ptc=" + ptc + ", amount=\"" + amount + "\"");

        pin = new String();
        Intent it = new Intent(MainActivity.this, PinpadActivity.class);
        it.putExtra("ptc", ptc);
        it.putExtra("amount", amount);
        Log.d(TAG, "Intent prepared with ptc=" + ptc + ", amount=" + amount);

        Log.i(TAG, "Launching PinpadActivity...");
        synchronized (MainActivity.this) {
            activityResultLauncher.launch(it);
            try {
                Log.i(TAG, "Waiting for user to enter PIN (thread blocked)...");
                MainActivity.this.wait();  // Блокируем поток пока пользователь не введёт PIN
                Log.i(TAG, "✓ Wait complete, PIN=\"" + pin + "\"");
            } catch (InterruptedException ex) {
                Log.e(TAG, "✗ Wait interrupted: " + ex.getMessage());
                Thread.currentThread().interrupt();
            }
        }
        Log.i(TAG, "=== enterPin() RETURNING: \"" + pin + "\" ===");
        return pin;
    }


    @Override
    public void transactionResult(boolean result) {
        Log.i(TAG, "=== transactionResult() CALLED from C++ ===");
        Log.i(TAG, "Transaction result: " + (result ? "SUCCESS ✓" : "FAILED ✗"));

        // Показываем Toast в UI-потоке
        runOnUiThread(() -> {
            String message = result ? "ok" : "failed";
            Log.d(TAG, "Showing Toast: \"" + message + "\"");
            Toast.makeText(MainActivity.this, message, Toast.LENGTH_SHORT).show();
        });
        Log.i(TAG, "=== transactionResult() COMPLETE ===");
    }


    public void onButtonClick(View v) {
        Log.i(TAG, "=== onButtonClick() TRIGGERED ===");

        // Запускаем в фоновом потоке (не блокируем UI)
        new Thread(() -> {
            Log.d(TAG, "[Background Thread] Started");
            try {
                // Подготовка TRD: 9F0206000000000100 = сумма 1.00 р. в BCD-формате
                String trdHex = "9F0206000000000100";
                Log.d(TAG, "[Background] Converting TRD from hex: \"" + trdHex + "\"");
                byte[] trd = stringToHex(trdHex);

                if (trd == null) {
                    Log.e(TAG, "[Background] ✗ TRD conversion failed");
                    return;
                }
                Log.i(TAG, "[Background] ✓ TRD prepared: " + trd.length + " bytes");

                // Вызов native-метода transaction()
                Log.i(TAG, "[Background] Calling transaction()...");
                boolean ok = transaction(trd);
                Log.i(TAG, "[Background] ✓ transaction() returned: " + ok);

            } catch (Exception ex) {
                Log.e(TAG, "[Background] ✗ Transaction error: " + ex.getMessage());
                ex.printStackTrace();
            }
            Log.d(TAG, "[Background Thread] Finished");
        }).start();
        Log.i(TAG, "=== onButtonClick() COMPLETE (thread launched) ===");
    }
}