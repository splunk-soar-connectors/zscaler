# This source file is zscaler_view.py.
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
def get_ctx_result(result, submit_file=False):
    ctx_result = {}
    param = result.get_param()
    summary = result.get_summary()
    result_data = result.get_data()

    ctx_result["param"] = param

    if result_data:
        if submit_file:
            ctx_result["data"] = result_data[0]
        else:
            ctx_result["data"] = result_data

    if summary:
        ctx_result["summary"] = summary

    return ctx_result


def display_view(provides, all_app_runs, context):
    context["results"] = results = []
    for summary, action_results in all_app_runs:
        for result in action_results:
            ctx_result = get_ctx_result(result, submit_file=True)
            if not ctx_result:
                continue
            results.append(ctx_result)

    return "zscaler_submit_file.html"


def display_users(provides, all_app_runs, context):
    context["results"] = results = []

    for summary, action_results in all_app_runs:
        for result in action_results:
            ctx_result = get_ctx_result(result)
            if not ctx_result:
                continue
            results.append(ctx_result)

    return "zscaler_get_admin_users.html"
