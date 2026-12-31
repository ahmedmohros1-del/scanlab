/* Android permission classification + API behaviour map. */
(function (root) {
  'use strict';

  // protectionLevel = dangerous (runtime prompt) in AOSP
  var DANGEROUS = {
    READ_CALENDAR: 'التقويم', WRITE_CALENDAR: 'التقويم',
    READ_CALL_LOG: 'سجل المكالمات', WRITE_CALL_LOG: 'سجل المكالمات', PROCESS_OUTGOING_CALLS: 'سجل المكالمات',
    CAMERA: 'الكاميرا',
    READ_CONTACTS: 'جهات الاتصال', WRITE_CONTACTS: 'جهات الاتصال', GET_ACCOUNTS: 'جهات الاتصال',
    ACCESS_FINE_LOCATION: 'الموقع', ACCESS_COARSE_LOCATION: 'الموقع', ACCESS_BACKGROUND_LOCATION: 'الموقع',
    RECORD_AUDIO: 'الميكروفون',
    BLUETOOTH_SCAN: 'الأجهزة القريبة', BLUETOOTH_ADVERTISE: 'الأجهزة القريبة', BLUETOOTH_CONNECT: 'الأجهزة القريبة',
    NEARBY_WIFI_DEVICES: 'الأجهزة القريبة', UWB_RANGING: 'الأجهزة القريبة',
    POST_NOTIFICATIONS: 'الإشعارات',
    READ_PHONE_STATE: 'الهاتف', READ_PHONE_NUMBERS: 'الهاتف', CALL_PHONE: 'الهاتف', ANSWER_PHONE_CALLS: 'الهاتف',
    ADD_VOICEMAIL: 'الهاتف', USE_SIP: 'الهاتف', ACCEPT_HANDOVER: 'الهاتف',
    BODY_SENSORS: 'الحساسات', BODY_SENSORS_BACKGROUND: 'الحساسات', ACTIVITY_RECOGNITION: 'الحساسات',
    SEND_SMS: 'الرسائل', RECEIVE_SMS: 'الرسائل', READ_SMS: 'الرسائل', RECEIVE_WAP_PUSH: 'الرسائل', RECEIVE_MMS: 'الرسائل',
    READ_EXTERNAL_STORAGE: 'الملفات', WRITE_EXTERNAL_STORAGE: 'الملفات',
    READ_MEDIA_IMAGES: 'الملفات', READ_MEDIA_VIDEO: 'الملفات', READ_MEDIA_AUDIO: 'الملفات',
    READ_MEDIA_VISUAL_USER_SELECTED: 'الملفات', ACCESS_MEDIA_LOCATION: 'الملفات'
  };

  // special app access: granted in a separate system settings screen, not a runtime prompt
  var SPECIAL = {
    SYSTEM_ALERT_WINDOW: 'الظهور فوق التطبيقات',
    REQUEST_INSTALL_PACKAGES: 'تثبيت تطبيقات',
    MANAGE_EXTERNAL_STORAGE: 'كل الملفات',
    PACKAGE_USAGE_STATS: 'سجل استخدام التطبيقات',
    SCHEDULE_EXACT_ALARM: 'منبهات مضبوطة',
    USE_EXACT_ALARM: 'منبهات مضبوطة',
    WRITE_SETTINGS: 'إعدادات النظام',
    ACCESS_NOTIFICATION_POLICY: 'سياسة الإشعارات',
    BIND_NOTIFICATION_LISTENER_SERVICE: 'قراءة الإشعارات',
    MANAGE_OWN_CALLS: 'إدارة المكالمات',
    REQUEST_IGNORE_BATTERY_OPTIMIZATIONS: 'تجاهل توفير الطاقة'
  };

  // Play policy restricted but protectionLevel normal
  var POLICY = { QUERY_ALL_PACKAGES: 'كل التطبيقات المثبتة' };

  var NORMAL = ('INTERNET ACCESS_NETWORK_STATE ACCESS_WIFI_STATE CHANGE_WIFI_STATE WAKE_LOCK VIBRATE ' +
    'FOREGROUND_SERVICE FOREGROUND_SERVICE_DATA_SYNC FOREGROUND_SERVICE_SPECIAL_USE FOREGROUND_SERVICE_MEDIA_PLAYBACK ' +
    'FOREGROUND_SERVICE_LOCATION FOREGROUND_SERVICE_MICROPHONE FOREGROUND_SERVICE_CAMERA FOREGROUND_SERVICE_CONNECTED_DEVICE ' +
    'RECEIVE_BOOT_COMPLETED MODIFY_AUDIO_SETTINGS BLUETOOTH BLUETOOTH_ADMIN SET_WALLPAPER EXPAND_STATUS_BAR DISABLE_KEYGUARD ' +
    'INSTALL_SHORTCUT UNINSTALL_SHORTCUT CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE NFC READ_SYNC_SETTINGS ' +
    'WRITE_SYNC_SETTINGS AUTHENTICATE_ACCOUNTS USE_BIOMETRIC USE_FINGERPRINT REQUEST_DELETE_PACKAGES SET_ALARM ' +
    'TRANSMIT_IR FLASHLIGHT BROADCAST_STICKY KILL_BACKGROUND_PROCESSES REORDER_TASKS GET_TASKS').split(/\s+/);
  var NORMAL_MAP = {};
  NORMAL.forEach(function (n) { NORMAL_MAP[n] = true; });

  function classify(fullName) {
    var short = String(fullName || '').replace(/^android\.permission\./, '');
    if (DANGEROUS[short]) return { level: 'dangerous', group: DANGEROUS[short] };
    if (SPECIAL[short]) return { level: 'special', group: SPECIAL[short] };
    if (POLICY[short]) return { level: 'policy', group: POLICY[short] };
    if (NORMAL_MAP[short]) return { level: 'normal', group: null };
    return { level: 'unknown', group: null };
  }

  // API evidence per permission. cls = exact DEX class descriptor, methods/fields optional.
  // str = string constant (regex source) found in the DEX string table.
  var API = {
    SEND_SMS: [
      { cls: 'Landroid/telephony/SmsManager;', methods: ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'], label: 'SmsManager إرسال رسالة' }
    ],
    READ_SMS: [
      { cls: 'Landroid/provider/Telephony$Sms;', label: 'قراءة مزوّد الرسائل' },
      { cls: 'Landroid/provider/Telephony$Sms$Inbox;', label: 'صندوق الوارد' },
      { cls: 'Landroid/telephony/SmsManager;', methods: ['getAllMessagesFromIcc', 'getMessagesFromIcc'], label: 'قراءة رسائل الشريحة' },
      { str: 'content://sms', label: 'عنوان مزوّد الرسائل' }
    ],
    RECEIVE_SMS: [
      { cls: 'Landroid/provider/Telephony$Sms$Intents;', label: 'مستقبل الرسائل' },
      { cls: 'Landroid/telephony/SmsMessage;', methods: ['createFromPdu'], label: 'تحليل رسالة واردة' },
      { str: 'android\\.provider\\.Telephony\\.SMS_RECEIVED', label: 'بثّ استقبال رسالة' }
    ],
    READ_CONTACTS: [
      { clsPrefix: 'Landroid/provider/ContactsContract', label: 'قراءة جهات الاتصال' },
      { str: 'content://com\\.android\\.contacts', label: 'مزوّد جهات الاتصال' }
    ],
    WRITE_CONTACTS: [
      { cls: 'Landroid/provider/ContactsContract$RawContacts;', methods: ['insert', 'update', 'delete'], label: 'تعديل جهات الاتصال' }
    ],
    ACCESS_FINE_LOCATION: [
      { cls: 'Landroid/location/LocationManager;', methods: ['requestLocationUpdates', 'getLastKnownLocation', 'requestSingleUpdate'], label: 'طلب الموقع' },
      { clsPrefix: 'Lcom/google/android/gms/location/', label: 'خدمات موقع جوجل' },
      { clsPrefix: 'Landroid/location/', label: 'واجهات الموقع' }
    ],
    CAMERA: [
      { clsPrefix: 'Landroid/hardware/Camera', label: 'الكاميرا' },
      { clsPrefix: 'Landroid/hardware/camera2/', label: 'الكاميرا (camera2)' },
      { clsPrefix: 'Landroidx/camera/', label: 'الكاميرا (androidx)' },
      { cls: 'Landroid/media/MediaRecorder;', methods: ['setCamera'], label: 'تصوير بالفيديو' }
    ],
    RECORD_AUDIO: [
      { cls: 'Landroid/media/MediaRecorder;', methods: ['start', 'setAudioSource'], label: 'تسجيل صوت' },
      { cls: 'Landroid/media/AudioRecord;', label: 'تسجيل صوت خام' }
    ],
    SYSTEM_ALERT_WINDOW: [
      { cls: 'Landroid/provider/Settings;', methods: ['canDrawOverlays'], label: 'فحص صلاحية النوافذ' },
      { cls: 'Landroid/view/WindowManager$LayoutParams;', fields: ['TYPE_APPLICATION_OVERLAY'], label: 'نافذة فوق التطبيقات' }
    ],
    READ_PHONE_STATE: [
      { cls: 'Landroid/telephony/TelephonyManager;', methods: ['getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number', 'getIccCard'], label: 'بيانات الشريحة والجهاز' },
      { cls: 'Landroid/telephony/SubscriptionManager;', methods: ['getActiveSubscriptionInfoList'], label: 'بيانات الخطوط' }
    ],
    REQUEST_INSTALL_PACKAGES: [
      { clsPrefix: 'Landroid/content/pm/PackageInstaller', label: 'تثبيت تطبيق' },
      { str: 'application/vnd\\.android\\.package-archive', label: 'فتح ملف APK' },
      { str: 'android\\.intent\\.action\\.INSTALL_PACKAGE', label: 'طلب التثبيت' }
    ],
    QUERY_ALL_PACKAGES: [
      { cls: 'Landroid/content/pm/PackageManager;', methods: ['getInstalledPackages', 'getInstalledApplications', 'queryIntentActivities', 'queryIntentServices', 'queryBroadcastReceivers', 'getInstalledModules'], label: 'قراءة كل التطبيقات المثبتة' },
      { cls: 'Landroid/content/pm/LauncherApps;', methods: ['getActivityList'], label: 'قراءة تطبيقات المشغّل' }
    ],
    INTERNET: [
      { cls: 'Ljava/net/Socket;', label: 'اتصال شبكة' },
      { cls: 'Ljava/net/ServerSocket;', label: 'استقبال اتصالات' },
      { cls: 'Ljava/net/URL;', methods: ['openConnection', 'openStream'], label: 'فتح رابط' },
      { cls: 'Ljava/net/HttpURLConnection;', label: 'طلب HTTP' },
      { cls: 'Ljava/net/InetAddress;', label: 'تحليل عنوان' },
      { clsPrefix: 'Lokhttp3/', label: 'مكتبة okhttp' },
      { clsPrefix: 'Lcom/android/volley/', label: 'مكتبة volley' },
      { cls: 'Landroid/webkit/WebView;', methods: ['loadUrl', 'postUrl', 'loadDataWithBaseURL'], label: 'متصفح داخلي' }
    ],
    ACCESS_NETWORK_STATE: [
      { cls: 'Landroid/net/ConnectivityManager;', label: 'حالة الشبكة' }
    ],
    ACCESS_WIFI_STATE: [
      { cls: 'Landroid/net/wifi/WifiManager;', label: 'حالة الواي فاي' }
    ],
    FOREGROUND_SERVICE: [
      { cls: 'Landroid/app/Service;', methods: ['startForeground'], label: 'خدمة في المقدمة' },
      { cls: 'Landroid/content/Context;', methods: ['startForegroundService'], label: 'تشغيل خدمة في المقدمة' },
      { str: 'startForeground', label: 'خدمة في المقدمة' }
    ],
    POST_NOTIFICATIONS: [
      { cls: 'Landroid/app/NotificationManager;', methods: ['notify', 'notifyAsUser', 'createNotificationChannel'], label: 'إظهار إشعار' },
      { cls: 'Landroid/app/Notification$Builder;', label: 'بناء إشعار' },
      { cls: 'Landroid/app/Service;', methods: ['startForeground'], label: 'إشعار خدمة دائمة' },
      { cls: 'Landroidx/core/app/NotificationManagerCompat;', methods: ['notify'], label: 'إظهار إشعار' }
    ],
    RECEIVE_BOOT_COMPLETED: [
      { str: 'android\\.intent\\.action\\.BOOT_COMPLETED', label: 'التشغيل مع الإقلاع' }
    ],
    CALL_PHONE: [
      { cls: 'Landroid/telecom/TelecomManager;', methods: ['placeCall'], label: 'إجراء مكالمة' },
      { str: 'android\\.intent\\.action\\.CALL', label: 'طلب مكالمة' }
    ],
    READ_CALL_LOG: [
      { cls: 'Landroid/provider/CallLog$Calls;', label: 'قراءة سجل المكالمات' }
    ],
    MANAGE_EXTERNAL_STORAGE: [
      { cls: 'Landroid/os/Environment;', methods: ['isExternalStorageManager'], label: 'فحص صلاحية كل الملفات' }
    ],
    PACKAGE_USAGE_STATS: [
      { cls: 'Landroid/app/usage/UsageStatsManager;', label: 'قراءة سجل الاستخدام' }
    ],
    SCHEDULE_EXACT_ALARM: [
      { cls: 'Landroid/app/AlarmManager;', methods: ['setExact', 'setExactAndAllowWhileIdle', 'setAlarmClock', 'canScheduleExactAlarms'], label: 'منبه مضبوط' }
    ],
    WRITE_SETTINGS: [
      { cls: 'Landroid/provider/Settings$System;', methods: ['putInt', 'putString', 'putLong', 'putFloat'], label: 'تعديل إعدادات النظام' }
    ],
    BLUETOOTH_CONNECT: [
      { cls: 'Landroid/bluetooth/BluetoothAdapter;', methods: ['getRemoteDevice', 'getBondedDevices', 'getProfileConnectionState'], label: 'بلوتوث' },
      { clsPrefix: 'Landroid/bluetooth/BluetoothDevice;', label: 'بلوتوث' }
    ],
    BLUETOOTH_SCAN: [
      { cls: 'Landroid/bluetooth/le/BluetoothLeScanner;', label: 'بحث بلوتوث' }
    ],
    VIBRATE: [ { cls: 'Landroid/os/Vibrator;', label: 'اهتزاز' } ],
    WAKE_LOCK: [ { cls: 'Landroid/os/PowerManager$WakeLock;', label: 'منع النوم' } ],
    USE_BIOMETRIC: [ { clsPrefix: 'Landroidx/biometric/', label: 'بصمة' } ],
    ACTIVITY_RECOGNITION: [ { clsPrefix: 'Lcom/google/android/gms/location/ActivityRecognition', label: 'تعرّف النشاط' } ]
  };

  // permissions that can substitute for each other when checking "used but not declared"
  var RELATED = {
    ACCESS_FINE_LOCATION: ['ACCESS_COARSE_LOCATION'],
    ACCESS_COARSE_LOCATION: ['ACCESS_FINE_LOCATION'],
    ACCESS_BACKGROUND_LOCATION: ['ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION'],
    READ_MEDIA_IMAGES: ['READ_EXTERNAL_STORAGE'],
    READ_MEDIA_VIDEO: ['READ_EXTERNAL_STORAGE'],
    READ_MEDIA_AUDIO: ['READ_EXTERNAL_STORAGE'],
    READ_EXTERNAL_STORAGE: ['READ_MEDIA_IMAGES', 'READ_MEDIA_VIDEO', 'READ_MEDIA_AUDIO'],
    WRITE_EXTERNAL_STORAGE: ['MANAGE_EXTERNAL_STORAGE', 'WRITE_MEDIA_STORAGE'],
    BLUETOOTH_CONNECT: ['BLUETOOTH', 'BLUETOOTH_ADMIN'],
    BLUETOOTH_SCAN: ['BLUETOOTH', 'BLUETOOTH_ADMIN'],
    BLUETOOTH_ADVERTISE: ['BLUETOOTH', 'BLUETOOTH_ADMIN'],
    NEARBY_WIFI_DEVICES: ['ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION'],
    POST_NOTIFICATIONS: ['FOREGROUND_SERVICE'],
    RECEIVE_SMS: ['READ_SMS'],
    READ_SMS: ['RECEIVE_SMS'],
    SEND_SMS: ['READ_SMS', 'RECEIVE_SMS']
  };

  root.SL = root.SL || {};
  root.SL.perm = { classify: classify, API: API, DANGEROUS: DANGEROUS, SPECIAL: SPECIAL, POLICY: POLICY, NORMAL_MAP: NORMAL_MAP, RELATED: RELATED };
})(typeof globalThis !== 'undefined' ? globalThis : this);
