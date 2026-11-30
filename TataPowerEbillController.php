<?php

namespace App\Controllers;

use CodeIgniter\Controller;
use CodeIgniter\HTTP\ResponseInterface;
use CodeIgniter\RESTful\ResourceController;

error_reporting(0);
require_once(APPPATH . '/Libraries/RabbitMQTaskClient.php');
require_once(APPPATH . '/Libraries/Common.php');

use \Exception;
use \Common;
use \RabbitMQTaskClient;

class TataPowerEbillController extends ResourceController
{
    const CONST_TS = 'ts';
    const CONST_TXN = 'txn';
    const CONST_ORGID = 'orgId';
    const CONST_XMLNS = 'xmlns:ns2';
    const CONST_DOCDETAILS = 'DocDetails';
    const CONST_AT_ATTRIBUTES = '@attributes';
    const CONST_ATTRIBUTES = '_attributes';
    const DLPULLTEMPURI = 'http://tempuri.org/';
    const CONST_RESPONSESTATUS = 'ResponseStatus';
    const CONST_METHOD = 'POST';
    const CONST_STATUS = 'Status';
    const CONST_SMALL_STATUS = 'status';
    const CONST_DIGILOCKER_ID = 'DigiLockerId';
    const CONST_ERROR_MSG = 'Error_Message';
    const CONST_PULLURIRESPONSE = 'PullURIResponse';
    const CONST_ISSUER = 'issuer';
    const CONST_XMLSIGNER = 'xmlSigner';
    const CONST_EXTRA_INFO = 'additionalInfo';
    const CONST_ISR_URL = 'issuerEndpoint';
    const CONST_XMLSIGN_URL = 'xmlSignerEndpoint';
    const CONST_IS_METADATA = 'isMetadata';
    const CONST_CA_NO = 'canumber';
    const CONST_BILL_MONTH = 'billMonth';
    const CONST_BILL_YEAR = 'billYear';
    const CONST_APPLICATION_XML = 'Content-type: application/xml; charset=utf-8';
    const CONST_APPLICATION_JSON = 'Content-Type: application/json; charset=utf-8';
    const CONST_APPLICATION_URLENCODED = 'Content-Type: application/x-www-form-urlencoded; charset=utf-8';
    const MESSAGE_NOT_FOUND = 'Sorry for inconvenience caused, please try again [#MSGF404].';
    const FOOTER_NOT_FOUND = 'Sorry for inconvenience caused, please try again [#FOOTF404].';
    const METHOD_NOT_ALLOWED = ' method not allowed, please use the appropriate method [#IREQ405].';
    
// Initializes API
    public function __construct()
    {
        helper(['xml', 'security']);
        header(self::CONST_APPLICATION_XML);
        date_default_timezone_set("Asia/Calcutta");
        $this->reqFormats = ['both', 'pdf', 'xml', 'all'];
        $this->stateName = 'Delhi';

        $this->arrayData = [
            self::CONST_AT_ATTRIBUTES => [self::CONST_TS => null, self::CONST_TXN => null],
            self::CONST_DOCDETAILS => [self::CONST_DIGILOCKER_ID => null]
        ];

        $this->loadMessages();
        $this->loadConfigurations();
        $this->initializeLogArrays();
    }

    private function loadMessages()
    {
        // Retrieve custom messages from the 'Message' config file
        $customMessage = config('Message');
        $msgData = $customMessage->messages ?? null;

        if ($msgData) {
            foreach ($msgData as $key => $value) {
                $this->{$key} = $value ?? null;
            }
        } else {
            $this->response(self::MESSAGE_NOT_FOUND, null, null, 404);
        }
    }

    private function loadConfigurations()
    {
        // Retrieve custom configurations from the 'Config' config file
        $customConfig = config('Config');
        $configData = $customConfig->config ?? null;

        if ($configData) {
            foreach ($configData as $key => $value) {
                $this->{$key} = $value ?? null;
            }
        } else {
            $this->response($this->configNotFound, null, null, 404);
        }
    }

    private function initializeLogArrays()
    {
        // Initialize an array for logs that will be stored in an S3 bucket
        $this->s3BucketLogs = [
            'docType' => $this->docType,
            'createdDate' => date("Y-m-d\TH:i:s.000\Z"),
            'responseMessage' => null,
            'issuerId' => $this->issuerId,
            self::CONST_SMALL_STATUS => 'F',
            self::CONST_IS_METADATA => 'N',
        ];

        // Initialize an array for logs that will be sent to RabbitMQ for processing
        $this->rabbitMQLogs = [
            'digilockerId' => null,
            self::CONST_TXN => null,
            'createdOn' => null,
            'issuerId' => $this->issuerId,
            'docType' => $this->docType,
            'requestOriginURL' => $this->ENV == 'PROD' ? $this->requestOriginURL : $this->requestOriginBetaURL,
            self::CONST_EXTRA_INFO => [
                self::CONST_ISR_URL => null,
                'issuerHttpStatus' => null,
                'issuerResponseStatus' => null,
                'issuerErrorResponse' => null,
                self::CONST_XMLSIGN_URL => null,
                'xmlSignerHttpStatus' => null,
                'xmlSignerResponseStatus' => null,
                'xmlSignerErrorResponse' => null,
                'vcApiUrlEndpoint' => null,
                'vcHttpStatus' => null,
                'vcResponseStatus' => null,
            ],
            self::CONST_IS_METADATA => 'N',
            'requestOriginHttpStatus' => 200,
            'requestOriginResponseStatus' => null,
            'requestOriginErrorResponse' => null,
            'requestOriginErrorMessage' => null,
            'startTime' => null,
            'endTime' => null,
            self::CONST_TS => null
        ];
    }

    private function currentDateTimestamp()
    {
        return date('Y-m-d H:i:s');
    }

    /**
     * Encrypts the log data using OpenSSL encryption.
     *
     * @param array $logData - The log data that needs to be encrypted.
     * @return string|bool - Returns the encrypted data as a string, or false in case of an error.
     */
    private function encryptLogData($logData)
    {
        try {
            $iv = $this->encryptionIV;
            $key = $this->encryptionKey;
            $cipher = $this->encryptionCipher;

            return openssl_encrypt(json_encode($logData), $cipher, $key, 0, $iv);
        } catch (Exception $e) {
            return false;
        }
    }

    /**
     * Generates and sends logs to the S3 bucket.
     *
     * This function logs an error message in the S3 bucket logs array and calls the service
     * to send the logs if the logging feature is enabled.
     *
     * @param string $errorMessage - The error message to be logged.
     * @return bool - Returns true if the logs were successfully sent, or false on failure.
     */
    private function generateS3BucketLogs($errorMessage)
    {
        if ($this->request->getHeaderLine('X-UnitTest-Request')) {
            $this->s3bLogsReporting = true;
        }

        if (!$this->s3bLogsReporting) {
            return false;
        }

        try {
            $this->s3BucketLogs['responseMessage'] = $errorMessage;
            return $this->s3bLogsApiService($this->s3BucketLogs);
        } catch (Exception $e) {
            return false;
        }
    }

    /**
     * Sends encrypted log data to the S3 bucket logging service via API.
     *
     * This function encrypts the log data and sends it to the S3 bucket via a POST request
     * using cURL. It includes headers such as content type and authorization for security.
     *
     * @param array $logData - The log data that needs to be sent to the S3 bucket.
     * @return bool - Returns true if the log data is successfully sent and acknowledged, or false on failure.
     */
    private function s3bLogsApiService($logData)
    {
        try {
            $encryptedLogData = $this->encryptLogData($logData);

            $postData = stripslashes(json_encode([
                'fileName' => $this->fileName ?? 'INVALID-' . date('Ymd-His'),
                'logData' => $encryptedLogData,
                'directoryName' => $this->directoryName,
                self::CONST_TS => $this->rabbitMQLogs[self::CONST_TS]
            ]));

            $keyHash = hash('SHA256', $this->authorizationKey . $this->rabbitMQLogs[self::CONST_TS]);

            $headers = array(
                self::CONST_APPLICATION_JSON,
                'Authorization: ' . $keyHash
            );

            $curlResult = Common::curlRequests($this->s3bLogsEndpoint, $headers, self::CONST_METHOD, array(
                'post_data' => $postData,
                'proxy_url' => $this->proxyEndpoint,
                'connect_timeout' => $this->connectionTimeout,
                'curl_timeout' => $this->issuerCurlTimeout
            ));

            $response = $curlResult[0];
            $finalData = json_decode($response, true);

            if ($curlResult[3] || $curlResult[1] == 408) {
                return false;
            }

            if (isset($finalData['msg']) && strtolower($finalData['msg']) == 'success') {
                return true;
            }

            return false;
        } catch (Exception $e) {
            return false;
        }
    }

    /**
     * Sends RabbitMQ logs to the RabbitMQ logging service via API.
     *
     * This function captures the log data, adds the current end time, and sends it
     * to the RabbitMQ logging service using cURL with proper headers and authorization.
     *
     * @return bool - Returns true if the logs were successfully sent, or false on failure.
     */
    private function rmqLogsApiService()
    {
        try {
            if ($this->rmqLogsReporting) {
                $this->rabbitMQLogs['endTime'] = $this->currentDateTimestamp();
                $postData = stripslashes(json_encode($this->rabbitMQLogs));

                $rabbit = RabbitMQTaskClient::addToRMQLogs($postData);
                if (isset($rabbit['status']) && $rabbit['status'] == 0) {
                    return false;
                }

                return true;
            } else {
                return false;
            }
        } catch (Exception $e) {
            return false;
        }
    }

    /**
     * Validates HMAC and key hash from the request headers.
     *
     * This function validates the HMAC and key hash sent with the request by comparing them
     * with calculated values. If either validation fails, it generates an error response with
     * the appropriate error code.
     *
     * @param array $this->arrayData - The response data to send in case of an error.
     * @param string $ts - The timestamp sent with the request, used in hash generation.
     * @param string $keyhash - The key hash sent with the request for validation.
     * @return bool - Returns true if the validation succeeds; otherwise, responds with an error.
     */
    private function hmacValidation($getReqBody, $ts, $keyhash)
    {
        try {
            $hmac = base64_encode(hash_hmac('sha256', $getReqBody, $this->apiKey));
            $headersHmac = null;

            if (!$this->request->getHeaderLine('X-UnitTest-Request')) {
                $headers = getallheaders();
                $headersHmac = $headers['X-Digilocker-Hmac'];
            } else {
                $headersHmac = $this->request->getHeaderLine('X-Digilocker-Hmac');
            }

            if ($hmac != $headersHmac) {
                $errorMessage = $this->invalidKeyhashHmac . '[#HMAC401].';
            }

            $keyHash = hash('SHA256', $this->apiKey . $ts);

            if ($keyHash != $keyhash) {
                $errorMessage = $this->invalidKeyhashHmac . '[#KHASH401].';
            }

            if (isset($errorMessage)) {
                $this->response($errorMessage, null, null, 401);
            }
            return true;
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#HMACEXC401].';
            $this->response($errorMessage, null, null, 500);
        }
    }

    /**
     * Validates the form data based on predefined validation rules and custom error messages.
     *
     * This function performs server-side validation of the form data sent in the request.
     * It uses CodeIgniter 4's validation service to enforce rules and return error messages
     * if the data does not meet the criteria.
     *
     * @param array $this->arrayData - The form data to validate, which includes document details.
     * @return bool - Returns true if the validation passes; otherwise, it responds with an error.
     * @throws Exception - If an unexpected error occurs during validation.
     */
    private function formValidation()
    {
        try {
            $validation = \Config\Services::validation();
            $rules = $this->getValidationRules();
            $customMessages = $this->getCustomErrorMessages();
            $validation->setRules($rules, $customMessages);
            $docDetails = $this->arrayData[self::CONST_DOCDETAILS] ?? [];

            if (!$validation->run($docDetails)) {
                $errors = $validation->getErrors();
                $firstError = reset($errors);
                $this->response($firstError . '[#IREQ400].', null, null, 400);
                return false;
            }

            return true;
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#IREQEXC500].';
            $this->response($errorMessage, null, null, 500);
            return false;
        }
    }

    /**
     * Defines and returns the validation rules for form fields.
     *
     * @return array - An array of validation rules for each form field.
     */
    private function getValidationRules()
    {
        $isInList = $this->ENV == 'PROD' ? 'in_list[' . $this->issuerId . ']' : null;
        return [
            'orgId' => 'required|trim|' . $isInList,
            'DocType' => 'required|alpha|min_length[4]|max_length[10]|trim|in_list[' . $this->docType . ']',
            self::CONST_CA_NO => 'required|numeric|max_length[12]|trim',
            self::CONST_BILL_MONTH => 'required|in_list[January,February,March,April,May,June,July,August,September,October,November,December]',
            self::CONST_BILL_YEAR => 'required|integer|greater_than_equal_to[2020]|less_than_equal_to[2029]',
        ];
    }

    /**
     * Defines and returns custom error messages for validation rules.
     *
     * @return array - An array of custom error messages for each validation rule.
     */
    private function getCustomErrorMessages()
    {
        return [
            'orgId' => [
                'required' => $this->blankIssuerId,
                'in_list' => $this->invalidIssuerId
            ],
            'DocType' => [
                'required' => $this->blankDocType,
                'alpha' => $this->invalidDocType,
                'min_length' => $this->invalidDocType,
                'max_length' => $this->invalidDocType,
                'in_list' => $this->invalidDocType
            ],
            self::CONST_CA_NO => [
                'required' => $this->blankCANo,
                'numeric' => $this->invalidCANo,
                'max_length' => $this->invalidCANo
            ],
            self::CONST_BILL_MONTH => [
                'required' => $this->blankBillMonth,
                'in_list' => $this->invalidBillMonth
            ],
            self::CONST_BILL_YEAR => [
                'required' => $this->blankBillYear,
                'integer' => $this->invalidBillYear,
                'greater_than_equal_to' => $this->invalidBillYear,
                'less_than_equal_to' => $this->invalidBillYear
            ]
        ];
    }

    /**
     * Get Month Number
     */
    private function getMonthNumber(string $monthName): string
    {
        return date('m', strtotime($monthName));
    }

    /**
     * Main service handler function.
     *
     * This function handles incoming POST requests, processes XML data, validates input fields,
     * performs HMAC validation, form validation, and communicates with issuer API services.
     * It also generates logs and responds with either success or error messages based on the outcome.
     */
    public function service()
    {
        libxml_use_internal_errors(true);
        if ($_SERVER['REQUEST_METHOD'] !== self::CONST_METHOD) {
            $errorMessage = $_SERVER['REQUEST_METHOD'] . self::METHOD_NOT_ALLOWED;
            $this->response($errorMessage, null, null, 405);
        }

        $getReqBody = $this->request->getBody();
        $this->s3BucketLogs['inputRequest'] = $getReqBody;
        $xmlData = simplexml_load_string($getReqBody, "SimpleXMLElement", LIBXML_NOCDATA);
        $this->arrayData = json_decode(json_encode($xmlData), true);
        $this->rabbitMQLogs['inputRequest'] = $this->encryptLogData(base64_encode($getReqBody));

        try {
            $this->arrayData[self::CONST_DOCDETAILS][self::CONST_ORGID] = $this->arrayData[self::CONST_AT_ATTRIBUTES][self::CONST_ORGID] ?? null;
            $docDetails = $this->arrayData[self::CONST_DOCDETAILS] ?? [];
            $attributes = $this->arrayData[self::CONST_AT_ATTRIBUTES] ?? [];

            $ts = $attributes[self::CONST_TS] ?? null;
            $txn = $attributes[self::CONST_TXN] ?? null;
            $ver = $attributes['ver'] ?? null;
            $format = $attributes['format'] ?? null;
            $keyhash = $attributes['keyhash'] ?? null;

            $digiLockerId = $docDetails[self::CONST_DIGILOCKER_ID] ?? null;
            
            // Prepare RabbitMQ logs with transaction details, timestamps, and IDs
            $this->rabbitMQLogs['docType'] = $this->docType;
            $this->s3BucketLogs['docType'] = $this->docType;
            $this->rabbitMQLogs['digilockerId'] = $digiLockerId ?? null;
            $this->rabbitMQLogs[self::CONST_TXN] = $txn ?? null;
            $this->rabbitMQLogs['createdOn'] = $ts ?? null;
            $this->rabbitMQLogs['ts'] = $ts ?? null;
            $this->rabbitMQLogs['startTime'] = $this->currentDateTimestamp();

            /** Check Month and Year not in future */
            $currentYear = date('Y');
            $currentMonth = date('F');
            $billYear = isset($docDetails[self::CONST_BILL_YEAR]) ? (int) $docDetails[self::CONST_BILL_YEAR] : null;
            $billMonth = $docDetails[self::CONST_BILL_MONTH] ?? null;
            if ($billYear > $currentYear || ($billYear == $currentYear && $this->getMonthNumber($billMonth) > $this->getMonthNumber($currentMonth))) {
                $errorMessage = $this->futureMonthYear;
                $this->response($errorMessage . '[#IREQ400].', null, null, 400);
            }
            /** End Check Month and Year not in future */

            // concatination of month and year as per provided format in request MMYYYY
            $billMonth = isset($docDetails[self::CONST_BILL_MONTH]) && isset($docDetails[self::CONST_BILL_YEAR]) ? $this->getMonthNumber($docDetails[self::CONST_BILL_MONTH]) . $docDetails[self::CONST_BILL_YEAR] : null;

            $orgId = $docDetails[self::CONST_ORGID] ?? null;
            $caNumber = isset($xmlData->DocDetails->canumber) && trim((string) $xmlData->DocDetails->canumber) !== '' ? trim((string) $xmlData->DocDetails->canumber) : null;
            // $billMonth = isset($xmlData->DocDetails->billMonth) && trim((string)$xmlData->DocDetails->billMonth) !== '' ? trim((string)$xmlData->DocDetails->billMonth) : null;

            $docId = (!empty($caNumber) && !empty($billMonth)) ? (string) $caNumber . $billMonth : null;
            $this->fileName = $docId . '-' . $txn . date('-His');

            $this->rabbitMQLogs['docId'] = $docId ?? null;

            // Perform HMAC validation to ensure request integrity
            $this->hmacValidation($getReqBody, $ts, $keyhash);

            // Validate form data (such as DocType, ForceNo) based on predefined rules
            $this->formValidation();

            // Call Issuer API service to get the response
            $outputArray = $this->issuerApiService($caNumber, $billMonth);

            $docContent = isset($outputArray['docContent']) ? $outputArray['docContent'] : null;
            unset($outputArray['docContent']);

            $address = $outputArray['address'] ?? '';
            preg_match('/\b\d{6}\b/', $address, $matches);
            $outputArray['postalCode'] = $matches[0] ?? null;

            $this->URI = $orgId . '-' . $this->docType . '-' . $docId;
            $this->arrayData[self::CONST_DOCDETAILS]['URI'] = $this->URI;

            if (in_array($format, $this->reqFormats)) {
                $signedDocContent = $docContent;
                $signedDataContent = $this->generateArrayToXML($outputArray, $caNumber, $billMonth);
            }

            if (in_array($format, array('all', 'metadata'))) {
                $metadataContent = $this->generateArrayToMetadata($outputArray, $caNumber, $billMonth);
            }

            if (in_array($format, array('all', 'vc'))) {
                $vcContent = $this->generateArrayToVC($outputArray, $caNumber, $billMonth);
            }

            $this->arrayData[self::CONST_DOCDETAILS]['DocContent'] = $signedDocContent ?? null;
            $this->arrayData[self::CONST_DOCDETAILS]['DataContent'] = $signedDataContent ?? null;
            $this->arrayData[self::CONST_DOCDETAILS]['metadataContent'] = $metadataContent ?? null;
            $this->arrayData[self::CONST_DOCDETAILS]['VcContent'] = $vcContent ?? null;

            return $this->successResponse($outputArray);
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#SRVCEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    /**
     * Executes a request to the issuer's API service and handles the response.
     *
     * This private function is responsible for constructing the payload, sending the request
     * to the issuer's API, and processing the response. It includes error handling for various
     * HTTP status codes and exceptions.
     *
     * @return string|null The base64-encoded document data if successful, or null on failure.
     */
    private function issuerApiService($caNumber, $billMonth)
    {
        try {
            $postData = json_encode([
                "canumber" => $caNumber,
                "billMonth" => $billMonth
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); // Encode without escaping slashes/unicode

            $this->s3BucketLogs['issuerApiRequest'] = $postData;
            $this->s3BucketLogs['issuerApiRequestTS'] = $this->currentDateTimestamp();
            $this->s3BucketLogs['issuerApiUrlEndpoint'] = $this->issuerEndpoint;
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO][self::CONST_ISR_URL] = $this->issuerEndpoint;

            $curlResult = Common::curlRequests($this->issuerEndpoint, self::CONST_APPLICATION_JSON, self::CONST_METHOD, array(
                'post_data' => $postData,
                'proxy_url' => $this->proxyEndpoint,
                'connect_timeout' => $this->connectionTimeout,
                'curl_timeout' => $this->issuerCurlTimeout
            ));



            $this->s3BucketLogs['issuerApiStatus'] = 'F';
            $this->s3BucketLogs['issuerApiResponse'] = isset($curlResult[0]) ? $curlResult[0] : $curlResult;
            $this->s3BucketLogs['issuerApiResponseTS'] = $this->currentDateTimestamp();

            if ($curlResult[3] || $curlResult[1] == 408) {
                $errorMessage = $this->couldNotProcess . '[#ISR504].';
                $this->response($errorMessage, $curlResult, self::CONST_ISSUER, 504);
            } elseif (!in_array($curlResult[1], [200, 400, 401, 404], true)) {
                $errorMessage = $this->requestingService . '[#ISR' . $curlResult[1] . '].';
                $this->response($errorMessage, $curlResult, self::CONST_ISSUER, 500);
            } else {
                $response = $curlResult[0];

                $finalData = json_decode($response, true);

                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerHttpStatus'] = $finalData['status'];
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerResponseStatus'] = 'F';
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerErrorResponse'] = base64_encode($curlResult[0]);

                // Check if the response contains docContent blank
                $docContent = $finalData['data'][0]['docContent'] ?? '';

                if (trim($docContent) === '') {
                    return $this->response(
                        $this->documentNotFound . '[#ISRB404]',
                        null,
                        null,
                        404
                    );
                }


                if ($finalData['status'] == 200) {
                    $this->s3BucketLogs['issuerApiStatus'] = 'S';
                    $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerHttpStatus'] = 200;
                    $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerResponseStatus'] = 'S';
                    $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['issuerErrorResponse'] = null;
                    $this->rabbitMQLogs['inputRequest'] = null;
                    return $finalData['data'][0];
                } else {
                    $errorMessage = $this->documentNotFound . '[#ISR' . $finalData['status'] . '].';
                    $this->response($errorMessage, $curlResult, self::CONST_ISSUER, 404);
                }
            }
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#ISREXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    private function generateArrayToVC($outputArray, $caNumber, $billMonth)
    {
        $vcContent = null;
        try {
            $vcData = [
                "response_type" => "sd-jwt",
                "credential_type" => "UtilityElectricityCredential",
                "credential_subject" => [
                    "organizationName" => $this->orgName,
                    "fullName" => $outputArray['name'] ?? '',
                    "consumerNumber" => $caNumber ?? '',
                    "address" => $outputArray['address'] ?? '',
                    "postalCode" => $outputArray['postalCode'] ?? '',
                    "addressStateProvince" => $this->stateName,
                    "addressCountry" => 'IN',
                    "serviceConnectionDate" => '',
                    "meterNumber" => '',
                    "capacitySanctionedLoad" => '',
                    "capacitySanctionedUnit" => ''
                ]
            ];

            $jsonVCData = json_encode($vcData);

            $ts = time();
            $key = $this->vcClientSecret . $this->vcClientId . $this->vcUserId . $ts;
            $hash = hash('sha256', $key);

            $headers = [
                'client-id: ' . $this->vcClientId,
                'ts: ' . $ts,
                'hash: ' . $hash,
                'user-id: ' . $this->vcUserId,
                self::CONST_APPLICATION_JSON
            ];

            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiRequest'] = base64_encode($jsonVCData);
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiRequestTS'] = date('Y-m-d H:i:s');
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiUrlEndpoint'] = $this->vcEndpoint;

            $curlResult = Common::curlRequests($this->vcEndpoint, $headers, 'POST', [
                'post_data' => $jsonVCData,
                'proxy_url' => $this->proxyEndpoint,
                'connect_timeout' => $this->connectionTimeout,
                'curl_timeout' => $this->curlTimeout
            ]);

            $data = json_decode($curlResult[0] ?? '', true);
            if (is_array($data)) {
                $vcContent = $data['vc'] ?? null;
                $this->vcType = $data['vc_type'] ?? null;
            }

            if ($curlResult[1] == 200 || $curlResult[1] == 201) {
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcHttpStatus'] = 200;
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcResponseStatus'] = 'S';
            } else {
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiStatus'] = 'F';
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiHttpStatus'] = isset($curlResult[1]) ? $curlResult[1] : null;
                $encoded = isset($curlResult[0]) ? $curlResult[0] : $curlResult;
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiResponse'] = base64_encode($encoded);
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['vcApiResponseTS'] = date('Y-m-d H:i:s');
            }

            return $vcContent;
        } catch (Exception $e) {
            return $vcContent;
        }
    }

    /**
     * Maps error codes to their respective error messages for issuer responses.
     *
     * This private method provides a centralized way to translate error codes
     * into human-readable error messages, making it easier to debug and handle
     * specific errors in API responses.
     *
     * @param string $errorCode The error code received from the issuer's response.
     *
     * @return string|null The corresponding error message if the code is found,
     * or null if the code is unrecognized.
     */

    private function generateArrayToXML($outputArray, $caNumber, $billMonth)
    {
        try {
            $dataContent = $this->dataContentService($outputArray, $caNumber, $billMonth);
            $xmlDataToSign = $this->xmlDataService($dataContent['Certificate']);

            return $this->signXMLService(base64_encode($xmlDataToSign));

        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#XMLEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    /**
     * Signs the XML data using a remote signing service.
     *
     * This function prepares the necessary data, including HMAC authentication, and sends a
     * request to a remote signing service to sign the XML data. The response is processed to
     * retrieve the signed document or handle errors appropriately.
     *
     * @param string $xmlData The base64-encoded XML data to be signed.
     *
     * @return string|null The signed document content if successful, or null on failure.
     */
    private function signXMLService($xmlData)
    {
        try {
            $ts = time();
            $hmac = hash('SHA256', $this->appSecret . $this->clientSecret . $this->clientid . $ts);

            $postData = array(
                'client_id' => $this->clientid,
                'ts' => $ts,
                'hmac' => $hmac,
                'uri' => $this->URI,
                'base64Data' => $xmlData
            );
            $postString = http_build_query($postData, '', '&');

            $this->s3BucketLogs['xmlApiRequest'] = $postString;
            $this->s3BucketLogs['xmlApiRequestTS'] = $this->currentDateTimestamp();
            $this->s3BucketLogs['xmlApiUrlEndpoint'] = $this->xmlSignGeneratorApiUrl;
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['xmlSignerEndpoint'] = $this->xmlSignGeneratorApiUrl;

            $curlResult = Common::curlRequests($this->xmlSignGeneratorApiUrl, self::CONST_APPLICATION_URLENCODED, self::CONST_METHOD, array(
                'post_data' => $postString,
                'proxy_url' => $this->proxyEndpoint,
                'connect_timeout' => $this->connectionTimeout,
                'curl_timeout' => $this->curlTimeout
            ));

            $this->s3BucketLogs['xmlApiStatus'] = 'F';
            $this->s3BucketLogs['xmlApiResponse'] = isset($curlResult[0]) ? $curlResult[0] : $curlResult;
            $this->s3BucketLogs['xmlApiResponseTS'] = $this->currentDateTimestamp();

            if ($curlResult[3]) {
                $errorMessage = $this->couldNotProcess . '[#XMLSIG504].';
                $this->response($errorMessage, $curlResult, self::CONST_XMLSIGNER, 504);
            } elseif ($curlResult[1] !== 200) {
                $errorMessage = $this->requestingService . '[#XMLSIG' . $curlResult[1] . '].';
                $this->response($errorMessage, $curlResult, self::CONST_XMLSIGNER, 500);
            } else {
                $response = $curlResult[0];
            }
            $finalData = json_decode($response, true);
            if ($curlResult[1] == 200 && isset($finalData['DocContent']) && strlen($finalData['DocContent']) > 100) {
                $this->s3BucketLogs['xmlApiStatus'] = 'S';
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['xmlSignerHttpStatus'] = 200;
                $this->rabbitMQLogs[self::CONST_EXTRA_INFO]['xmlSignerResponseStatus'] = 'S';
                return $finalData['DocContent'];
            } else {
                $errorMessage = $this->inconvenienceCaused . '[#XMLSIG404].';
                $this->response($errorMessage, $curlResult, self::CONST_XMLSIGNER, 404);
            }
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#XMLSIGEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    /**
     * Prepares the structured data content for generating the XML.
     *
     * This private function builds an associative array representing the content and metadata
     * required for the XML structure. It includes details about the certificate, issuing organization,
     * recipient, and other relevant attributes. The structure adheres to a predefined schema.
     *
     * @return array|null An associative array containing the data for XML generation, or null if an error occurs.
     */
    private function dataContentService($outputArray, $caNumber, $billMonth)
    {
        try {
            return [
                'Certificate' => [
                    self::CONST_ATTRIBUTES => [
                        'language' => '99',
                        'name' => $this->docName,
                        'type' => $this->docType,
                        'number' => $caNumber ?? null,
                        'issuedAt' => $this->stateName,
                        'issueDate' => null,
                        'validFromDate' => null,
                        self::CONST_SMALL_STATUS => 'A', // 'A/E/R/S'
                    ],
                    'IssuedBy' => [
                        'Organization' => [
                            self::CONST_ATTRIBUTES => [
                                'name' => $this->orgName,
                                'code' => null,
                                'tin' => null,
                                'uid' => null,
                                'type' => $this->type // 'CG/SG/NG'
                            ],
                            'Address' => [
                                self::CONST_ATTRIBUTES => [
                                    'type' => 'official', // present/permanent/mailing/official
                                    'line1' => null,
                                    'line2' => null,
                                    'house' => null,
                                    'landmark' => null,
                                    'locality' => null,
                                    'vtc' => null,
                                    'district' => null,
                                    'pin' => null,
                                    'state' => $this->stateName,
                                    'country' => 'IN'
                                ]
                            ],
                        ],
                    ],
                    'IssuedTo' => [
                        'Person' => [
                            self::CONST_ATTRIBUTES => [
                                'uid' => null,
                                'title' => null,
                                'name' => $outputArray['name'] ?? null,
                                'dob' => $outputArray['dob'] ?? 'dd-mm-yyyy',
                                'age' => null,
                                'swd' => null,
                                'swdIndicator' => null, // swdIndicator="S/W/D"
                                'motherName' => null,
                                'gender' => $outputArray['gender'] ?? null,
                                'maritalStatus' => null,
                                'relationWithHof' => null,
                                'disabilityStatus' => null,
                                'category' => null,
                                'religion' => null,
                                'phone' => $outputArray['phone'] ?? null,
                                'email' => null
                            ],
                            'Address' => [
                                self::CONST_ATTRIBUTES => [
                                    'type' => 'permanent', //"present/permanent/mailing/official",
                                    'line1' => $outputArray['address'] ?? null,
                                    'line2' => null,
                                    'house' => null,
                                    'landmark' => null,
                                    'locality' => null,
                                    'vtc' => null,
                                    'district' => null,
                                    'pin' => $outputArray['postalCode'] ?? null,
                                    'state' => $this->stateName,
                                    'country' => 'IN'
                                ]
                            ],
                            'Photo' => null
                        ],
                    ],
                    'CertificateData' => [
                        'Consumer' => [
                            self::CONST_ATTRIBUTES => [
                                'phoneNumber' => $outputArray['phone'] ?? null,
                                'consumerName' => $outputArray['name'] ?? null,
                                'caNumber' => $caNumber ?? null,
                                'billMonth' => $billMonth ?? null,
                                'verifiedOn' => date('d-m-Y H:i:s')
                            ]
                        ],
                    ],
                    'Signature' => null
                ],
            ];
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#XMLEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    private function generateArrayToMetadata($outputArray, $caNumber, $billMonth)
    {
        try {
            $metadataArray = [];
            $metadataArray['service'] = "TATA POWER EBILL";
            $metadataArray['name'] = $outputArray['name'] ?? null;
            $metadataArray['dob'] = $outputArray['dob'] ?? null;
            $metadataArray['gender'] = $outputArray['gender'] ?? null;
            $metadataArray['phone'] = $outputArray['phone'] ?? null;
            $metadataArray['canumber'] = $caNumber ?? null;
            $metadataArray['billMonth'] = $billMonth ?? null;
            $metadataArray['address'] = $outputArray['address'] ?? null;
            $metadataArray['verified_on'] = date('d-m-Y H:i:s');

            $this->rabbitMQLogs[self::CONST_IS_METADATA] = 'Y';
            $this->s3BucketLogs[self::CONST_IS_METADATA] = 'Y';

            return $metadataArray;
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#METAEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    private function setXmlAttributes($element, $attributes, $keys)
    {
        try {
            foreach ($keys as $key) {
                if (isset($attributes[$key])) {
                    $element->setAttribute($key, $attributes[$key]);
                } else {
                    $element->setAttribute($key, null);
                }
            }
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#XMLDSEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    private function xmlDataService($data)
    {
        try {
            $xml = new \DOMDocument('1.0', "utf-8");
            $xml->formatOutput = true;

            $certificate = $xml->createElement("Certificate");
            $xml->appendChild($certificate);

            $this->setXmlAttributes($certificate, $data[self::CONST_ATTRIBUTES], [
                "language",
                "name",
                "type",
                "number",
                "validFromDate",
                "issuedAt",
                "issueDate",
                "status"
            ]);

            $issuedBy = $xml->createElement("IssuedBy");
            $certificate->appendChild($issuedBy);

            $organization = $xml->createElement("Organization");
            $issuedBy->appendChild($organization);
            $this->setXmlAttributes($organization, $data['IssuedBy']['Organization'][self::CONST_ATTRIBUTES], [
                "name",
                "code",
                "tin",
                "uid",
                "type"
            ]);

            $orgAddressData = $data['IssuedBy']['Organization']['Address'][self::CONST_ATTRIBUTES];
            $orgAddress = $xml->createElement("Address");
            $organization->appendChild($orgAddress);
            $this->setXmlAttributes($orgAddress, $orgAddressData, [
                "type",
                "line1",
                "line2",
                "house",
                "landmark",
                "locality",
                "vtc",
                "district",
                "pin",
                "state",
                "country"
            ]);

            $issuedTo = $xml->createElement("IssuedTo");
            $certificate->appendChild($issuedTo);

            $issuedToPersons = $xml->createElement("Person");
            $issuedTo->appendChild($issuedToPersons);

            $personData = $data['IssuedTo']['Person'][self::CONST_ATTRIBUTES];
            $this->setXmlAttributes($issuedToPersons, $personData, [
                "uid",
                "title",
                "name",
                "dob",
                "age",
                "swd",
                "uid",
                "swdIndicator",
                "motherName",
                "gender",
                "maritalStatus",
                "relationWithHof",
                "disabilityStatus",
                "category",
                "religion",
                "phone",
                "email"
            ]);

            $addressData = $data['IssuedTo']['Person']['Address'][self::CONST_ATTRIBUTES];
            $address = $xml->createElement("Address");
            $issuedToPersons->appendChild($address);
            $this->setXmlAttributes($address, $addressData, [
                "type",
                "line1",
                "line2",
                "house",
                "landmark",
                "locality",
                "vtc",
                "district",
                "pin",
                "state",
                "country"
            ]);

            $photo = $xml->createElement("Photo");
            $issuedToPersons->appendChild($photo);
            $this->setXmlAttributes($photo, null, ["format"]);

            $certificateData = $xml->createElement("CertificateData");
            $certificate->appendChild($certificateData);

            $consumerData = $xml->createElement("Consumer");
            $certificateData->appendChild($consumerData);
            $consumerAttributes = $data['CertificateData']['Consumer'][self::CONST_ATTRIBUTES] ?? [];
            $this->setXmlAttributes($consumerData, $consumerAttributes, ["phoneNumber", "consumerName", "caNumber", "billMonth", 'verifiedOn']);

            return $xml->saveXML();
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#XMLDSEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

    /**
     * Constructs and sends a success XML response after logging necessary information.
     *
     * This function logs success status in both S3 and RabbitMQ, extracts details from the provided
     * array data, and constructs an XML response that includes document details.
     *
     * @param array $this->arrayData The input array containing document details and attributes.
     * @param string|null $mobile The mobile number to include in the response.
     */
    private function successResponse($outputArray)
    {
        // Log success in S3 bucket
        $this->s3BucketLogs[self::CONST_SMALL_STATUS] = 'Y';
        $this->generateS3BucketLogs(null);

        // Log success in RabbitMQ
        $this->rabbitMQLogs['requestOriginHttpStatus'] = 200;
        $this->rabbitMQLogs['requestOriginResponseStatus'] = 'S';
        $this->rmqLogsApiService();

        $docDetails = $this->arrayData[self::CONST_DOCDETAILS] ?? [];
        $attributes = $this->arrayData[self::CONST_AT_ATTRIBUTES] ?? [];

        // Prepare XML response
        header(self::CONST_APPLICATION_XML);
        http_response_code(200);

        $xml = new \DOMDocument('1.0', "utf-8");
        $xml->formatOutput = true;

        // Create main certificate element
        $certificate = $xml->createElement(self::CONST_PULLURIRESPONSE);
        $certificate->setAttribute("xmlns", self::DLPULLTEMPURI);
        $xml->appendChild($certificate);

        // Create ResponseStatus element
        $responseStatus = $xml->createElement("ResponseStatus");
        $responseStatus->setAttribute("Status", "1");
        $responseStatus->setAttribute(self::CONST_TS, $attributes[self::CONST_TS] ?? null);
        $responseStatus->setAttribute(self::CONST_TXN, $attributes[self::CONST_TXN] ?? null);
        $responseStatus->appendChild($xml->createTextNode("1"));
        $certificate->appendChild($responseStatus);

        // Create DocDetails element
        $docDetailsElement = $xml->createElement("DocDetails");
        $certificate->appendChild($docDetailsElement);

        // Create IssuedTo -> Persons -> Person structure
        $issuedTo = $xml->createElement("IssuedTo");
        $docDetailsElement->appendChild($issuedTo);
        $persons = $xml->createElement("Persons");
        $issuedTo->appendChild($persons);

        $perElement = $xml->createElement("Person");
        $persons->appendChild($perElement);
        $perElement->setAttribute("name", $outputArray['name'] ?? null);
        $perElement->setAttribute("dob", $outputArray['dob'] ?? null);
        $perElement->setAttribute("gender", $outputArray['gender'] ?? null);
        $perElement->setAttribute("phone", $outputArray['phone'] ?? null);

        $uri = $xml->createElement("URI", $docDetails['URI'] ?? null);
        $docDetailsElement->appendChild($uri);

        if (in_array($attributes['format'], $this->reqFormats)) {

            // Add DocContent and DataContent elements
            $docContent = $xml->createElement("DocContent", $docDetails['DocContent'] ?? null);
            $docDetailsElement->appendChild($docContent);

            $dataContent = $xml->createElement("DataContent", $docDetails['DataContent'] ?? null);
            $docDetailsElement->appendChild($dataContent);
        }

        if (in_array($attributes['format'], array('all', 'vc'))) {
            $vcContent = $docDetails['VcContent'] ?? null;
            $vcContentElement = $xml->createElement("VcContent", $vcContent);
            $docDetailsElement->appendChild($vcContentElement);

            $vcTypeElement = $xml->createElement("VcType", $this->vcType);
            $docDetailsElement->appendChild($vcTypeElement);
        }

        if (in_array($attributes['format'], array('all', 'metadata'))) {
            $metadataContent = $xml->createElement("MetadataContent");
            $docDetailsElement->appendChild($metadataContent);

            $service = $xml->createElement("service", $docDetails['metadataContent']['service'] ?? null);
            $metadataContent->appendChild($service);
            $name = $xml->createElement("name", $docDetails['metadataContent']['name'] ?? null);
            $metadataContent->appendChild($name);
            $dob = $xml->createElement("dob", $docDetails['metadataContent']['dob'] ?? null);
            $metadataContent->appendChild($dob);
            $gender = $xml->createElement("gender", $docDetails['metadataContent']['gender'] ?? null);
            $metadataContent->appendChild($gender);
            $phone = $xml->createElement("phone", $docDetails['metadataContent']['phone'] ?? null);
            $metadataContent->appendChild($phone);
            $canumber = $xml->createElement("canumber", $docDetails['metadataContent']['canumber'] ?? null);
            $metadataContent->appendChild($canumber);
            $billMonth = $xml->createElement("billMonth", $docDetails['metadataContent']['billMonth'] ?? null);
            $metadataContent->appendChild($billMonth);
            $address = $xml->createElement("address", $docDetails['metadataContent']['address'] ?? null);
            $metadataContent->appendChild($address);
            $verifiedOn = $xml->createElement("verifiedOn", $docDetails['metadataContent']['verified_on'] ?? null);
            $metadataContent->appendChild($verifiedOn);
        }

        echo $xml->saveXML(); // Send the constructed XML
        if (!$this->request->getHeaderLine('X-UnitTest-Request')) {
            exit(); // End the script
        } else {
            return true;
        }
    }

    /**
     * Prepares and sends an error response in XML format while logging necessary information.
     *
     * This function logs error details to S3 and RabbitMQ, prepares the error response data,
     * and generates an XML response to be sent back to the client.
     *
     * @param array $this->arrayData The input array containing document details and attributes.
     * @param string $errorMessage The error message to include in the response.
     * @param mixed $curlResult The result of the cURL request that encountered an error.
     * @param string $reqType The type of request being processed (used for logging).
     * @param int $httpCode The HTTP status code to return.
     */
    private function response($errorMessage, $curlResult, $reqType, $httpCode)
    {
        // Log error message to S3
        $this->generateS3BucketLogs($errorMessage);

        // Prepare RabbitMQ logs with error details
        $this->rabbitMQLogs['requestOriginHttpStatus'] = $httpCode;
        $this->rabbitMQLogs['requestOriginResponseStatus'] = 'F';
        $this->rabbitMQLogs['requestOriginErrorMessage'] = $errorMessage;

        // Retrieve HTTP status from cURL result
        $commonHttpStatus = $curlResult[1] ?? null;
        $commonErrorResponse = is_array($curlResult) ? base64_encode(serialize($curlResult)) : null;

        // Map request types to corresponding RabbitMQ log keys
        $logKeys = [
            self::CONST_ISSUER => 'issuer',
            self::CONST_XMLSIGNER => 'xmlSigner'
        ];

        // Log additional details based on request type
        if (isset($logKeys[$reqType])) {
            $logType = $logKeys[$reqType];
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]["{$logType}HttpStatus"] = $commonHttpStatus;
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]["{$logType}ResponseStatus"] = 'F';
            $this->rabbitMQLogs[self::CONST_EXTRA_INFO]["{$logType}ErrorResponse"] = $commonErrorResponse;
        }

        // Prepare data for XML response
        $docDetails = $this->arrayData[self::CONST_DOCDETAILS] ?? [];
        $atAttributes = $this->arrayData[self::CONST_AT_ATTRIBUTES] ?? [];

        // Generate XML response with error details
        $this->xmlResponse(
            [
                self::CONST_ATTRIBUTES => ["xmlns" => self::DLPULLTEMPURI],
                self::CONST_RESPONSESTATUS => [
                    self::CONST_ATTRIBUTES => [
                        self::CONST_STATUS => 0,
                        self::CONST_TS => $atAttributes[self::CONST_TS] ?? null,
                        self::CONST_TXN => $atAttributes[self::CONST_TXN] ?? null
                    ]
                ],
                self::CONST_DOCDETAILS => [
                    self::CONST_ERROR_MSG => $errorMessage,
                    self::CONST_DIGILOCKER_ID => $docDetails[self::CONST_DIGILOCKER_ID] ?? null
                ]
            ],
            $httpCode
        );

        if (!$this->request->getHeaderLine('X-UnitTest-Request')) {
            exit(); // End the script
        } else {
            return true;
        }
    }

    /**
     * Generates and outputs an XML response based on the provided data and HTTP status code.
     *
     * This function sets the appropriate headers, creates an XML structure from the input data,
     * and outputs the resulting XML while also logging the response for RabbitMQ.
     *
     * @param array $data The data array used to populate the XML response.
     * @param int $httpCode The HTTP status code to set for the response.
     */
    private function xmlResponse($data, $httpCode)
    {
        try {
            $resStatus = $data[self::CONST_RESPONSESTATUS][self::CONST_ATTRIBUTES];
            $docDetail = $data[self::CONST_DOCDETAILS];

            header(self::CONST_APPLICATION_XML);
            http_response_code($httpCode);

            $xml = new \DOMDocument('1.0', "utf-8");
            $xml->formatOutput = true;

            $certificate = $xml->createElement(self::CONST_PULLURIRESPONSE);
            $certificate->setAttribute(self::CONST_XMLNS, $data[self::CONST_ATTRIBUTES][self::CONST_XMLNS] ?? null);
            $xml->appendChild($certificate);

            $responseStatus = $xml->createElement(self::CONST_RESPONSESTATUS);
            $certificate->appendChild($responseStatus);
            $responseStatus->setAttribute(self::CONST_STATUS, $resStatus[self::CONST_STATUS] ?? null);
            $responseStatus->setAttribute(self::CONST_TS, $resStatus[self::CONST_TS] ?? null);
            $responseStatus->setAttribute(self::CONST_TXN, $resStatus[self::CONST_TXN] ?? null);
            $responseStatus->appendChild($xml->createTextNode(0));

            $docDetails = $xml->createElement(self::CONST_DOCDETAILS);
            $certificate->appendChild($docDetails);

            $errorMsg = $xml->createElement(self::CONST_ERROR_MSG, $docDetail[self::CONST_ERROR_MSG] ?? null);
            $docDetails->appendChild($errorMsg);

            $digiLockerId = $xml->createElement(self::CONST_DIGILOCKER_ID, $docDetail[self::CONST_DIGILOCKER_ID] ?? null);
            $docDetails->appendChild($digiLockerId);

            // Log the response for RabbitMQ
            $this->rabbitMQLogs['requestOriginErrorResponse'] = base64_encode($xml->saveXML());
            $this->rmqLogsApiService();

            // Output the generated XML
            echo $xml->saveXML();
        } catch (Exception $e) {
            $errorMessage = $this->unableToProccess . '[#RESEXC500]';
            $this->response($errorMessage, null, null, 500);
        }
    }

}
