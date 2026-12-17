/**
 * Created by usman on 7/24/17.
 */

/* Utilities */


function getCookie(name) {
    var cookieValue = null;
    if (document.cookie && document.cookie !== '') {
        var cookies = document.cookie.split(';');
        for (var i = 0; i < cookies.length; i++) {
            var cookie = jQuery.trim(cookies[i]);
            // Does this cookie string begin with the name we want?
            if (cookie.substring(0, name.length + 1) === (name + '=')) {
                cookieValue = decodeURIComponent(cookie.substring(name.length + 1));
                break;
            }
        }
    }
    return cookieValue;
}

/* Utilities ends here */


/* Java script code to Check Login status */
$("#verifyingLogin").hide();
$("#loginFailed").hide();


var application = angular.module('loginSystem', []);

application.config(['$interpolateProvider',

    function ($interpolateProvider) {
        $interpolateProvider.startSymbol('{$');
        $interpolateProvider.endSymbol('$}');
    }
]);

application.controller('loginSystem', function ($scope, $http, $window) {

    $scope.verifyCode = true;

    $scope.verifyLoginCredentials = function () {

        $("#verifyingLogin").show();


        var username = $scope.username;
        var password = $scope.password;
        var languageSelection = $scope.languageSelection;


        url = "/verifyLogin";

        var data = {
            username: username,
            password: password,
            languageSelection: languageSelection,
            twofa: $scope.twofa
        };

        var config = {
            headers: {
                'X-CSRFToken': getCookie('csrftoken')
            }
        };

        $http.post(url, data, config).then(ListInitialData, cantLoadInitialData);


        function ListInitialData(response) {

            if (response.data.loginStatus === 0) {
                $scope.errorMessage = response.data.error_message;
                $("#loginFailed").fadeIn();
            }else if(response.data.loginStatus === 2){
                $scope.verifyCode = false;
            }
            else {
                $("#loginFailed").hide();
                $window.location.href = afterLoginTarget();
            }


            $("#verifyingLogin").hide();
        }

        function cantLoadInitialData(response) {
        }


    };

    $scope.initiateLogin = function ($event) {
        var keyCode = $event.which || $event.keyCode;
        if (keyCode === 13) {
            $scope.verifyLoginCredentials();

        }

    };


});


/* Java script code to to Check Login status ends here */



// Where to go after a successful login: the page the visitor was on (?next=..., or the page that
// showed this login form in place), otherwise the dashboard. Only same-site paths are followed.
function afterLoginTarget() {
    function safe(path) {
        if (typeof path !== 'string' || path.charAt(0) !== '/' || path.charAt(1) === '/' || path.charAt(1) === '\\') { return ''; }
        if (/[\r\n\\]/.test(path) || path.length > 2000) { return ''; }
        var bare = path.split('?')[0].split('#')[0];
        if (bare === '/' || bare === '/logout' || bare === '/verifyLogin' || bare.indexOf('/api/') === 0) { return ''; }
        return path;
    }
    try {
        var next = new URLSearchParams(window.location.search).get('next');
        if (safe(next)) { return next; }
    } catch (e) {}
    var here = window.location.pathname + window.location.search;
    return safe(here) || '/base/';
}
